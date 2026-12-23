#include <darlingserver/process.hpp>
#include <darlingserver/recorded-dirent.h>
#include <darlingserver/recorded-stat-projection.hpp>
#include <darlingserver/image-generation.hpp>
#include <darlingserver/startup-filesystem.hpp>
#include <darlingserver/readonly-filesystem-protocol.h>
#include <darlingserver/exec-standard-descriptors.hpp>
#include <darlingserver/exec-startup.h>
#include <darlingserver/native-null.hpp>
#include "filesystem_path_support.hpp"
#include "retained-image-memory-fixture.hpp"
#include <condition_variable>
#include <cstdarg>
#include <csignal>
#include <dirent.h>
#include <thread>
#include <poll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>

using namespace DarlingServer;
using namespace ComponentTest;

// Match the opaque type in startup-filesystem.cpp. This marker exercises
// retention and refusal only, never a selected startup or a managed mount.
class DarlingServer::StartupFilesystemIdentity {};

namespace DarlingServer {
// The real fixed-source producer and its validator, without creating a
// selected startup origin or exposing any arbitrary-descriptor adoption API.
class NativeNullFixture {
public:
	static int capture(std::shared_ptr<const NativeNull>& output) { return NativeNull::capture(output); }
	static int inspect(int descriptor, struct stat& output) { return NativeNull::inspect(descriptor, output); }
};
}
thread_local unsigned processLockDepth, threadLockDepth, credentialLockDepth;
std::atomic<unsigned> lockedAllocations{0}, lockedNativeCalls{0}, lockedReleases{0}, lockedWaits{0};
static thread_local bool failNextAllocation, allocationFailureObserved;
// Model only the kernel command line during unpublished fork preparation.
// No memory request is made. The native policy check runs separately first.
static thread_local bool modelForkCommandLine;
extern "C" int __real_open(const char*, int, ...);
extern "C" int __wrap_open(const char* path, int flags, ...) {
	if (modelForkCommandLine && !strcmp(path, "/proc/cmdline") && flags == (O_RDONLY | O_CLOEXEC | O_NOFOLLOW)) {
		int pair[2];
		if (pipe2(pair, O_CLOEXEC)) return -1;
		FD writer(pair[1]);
		constexpr char policy[] = "proc_mem.force_override=never\n";
		if (write(writer.fd(), policy, sizeof(policy) - 1) != sizeof(policy) - 1) std::abort();
		return pair[0];
	}
	if (!(flags & O_CREAT) && (flags & O_TMPFILE) != O_TMPFILE) return __real_open(path, flags);
	va_list args;
	va_start(args, flags);
	mode_t mode = va_arg(args, mode_t);
	va_end(args);
	return __real_open(path, flags, mode);
}
__attribute__((noinline)) void* operator new(std::size_t size) {
	if (credentialLockDepth) ++lockedAllocations;
	if (failNextAllocation) { failNextAllocation = false; allocationFailureObserved = true; throw std::bad_alloc(); }
	if (void* pointer = std::malloc(size ? size : 1)) return pointer;
	throw std::bad_alloc();
}
__attribute__((noinline)) void operator delete(void* pointer) noexcept { std::free(pointer); }
__attribute__((noinline)) void operator delete(void* pointer, std::size_t) noexcept { std::free(pointer); }
const security_token_t KERNEL_SECURITY_TOKEN = {{0, 1}};
const audit_token_t KERNEL_AUDIT_TOKEN = {{0}};

static std::mutex taskMutex;
static std::condition_variable taskChanged;
static dtape_task_t* selectedTask;
static void pauseAfterTaskRelease();
void dtape_task_retain(dtape_task_t* task) {
	__atomic_add_fetch(&task->references, 1, __ATOMIC_RELAXED);
	{ std::lock_guard lock(taskMutex); selectedTask = task; }
	taskChanged.notify_all();
}
void dtape_task_release(dtape_task_t* task) {
	if (processLockDepth || threadLockDepth || credentialLockDepth) ++lockedReleases;
	__atomic_sub_fetch(&task->references, 1, __ATOMIC_RELAXED);
	pauseAfterTaskRelease();
}
extern "C" void dtape_sq_task_tokens_changed(dtape_task_t* task) { ++task->notifications; }
extern "C" bool __real_dtape_task_try_lock_credentials(dtape_task_t*);
extern "C" bool __wrap_dtape_task_try_lock_credentials(dtape_task_t* task) {
	bool result = __real_dtape_task_try_lock_credentials(task);
	if (result) ++credentialLockDepth;
	return result;
}
static thread_local int signalExitOnUnlock = -1;
extern "C" void __real_dtape_task_unlock_credentials(dtape_task_t*);
extern "C" void __wrap_dtape_task_unlock_credentials(dtape_task_t* task) {
	--credentialLockDepth;
	__real_dtape_task_unlock_credentials(task);
	if (signalExitOnUnlock >= 0) {
		if (write(signalExitOnUnlock, "x", 1) != 1) std::abort();
		signalExitOnUnlock = -1;
	}
}
extern "C" void __real_dtape_task_wait_for_credentials(dtape_task_t*);
extern "C" void __wrap_dtape_task_wait_for_credentials(dtape_task_t* task) {
	if (processLockDepth || threadLockDepth || credentialLockDepth) ++lockedWaits;
	__real_dtape_task_wait_for_credentials(task);
}

struct NativeGate {
	std::mutex mutex;
	std::condition_variable changed;
	bool entered = false, released = false;
	void enter() {
		std::unique_lock lock(mutex); entered = true; changed.notify_one();
		changed.wait(lock, [&] { return released; });
	}
	void wait() { std::unique_lock lock(mutex); changed.wait(lock, [&] { return entered; }); }
	void release() { std::lock_guard lock(mutex); released = true; changed.notify_one(); }
};
// This gate runs after actual selection has released its native locks. It can
// force changes between two selectors, without making up credentials or FDs.
static thread_local NativeGate* taskReleaseGate;
static void pauseAfterTaskRelease() {
	if (auto gate = taskReleaseGate) { taskReleaseGate = nullptr; gate->enter(); }
}
static std::atomic<NativeGate*> nativeGate{nullptr};
extern "C" int __real_name_to_handle_at(int, const char*, struct file_handle*, int*, int);
extern "C" int __wrap_name_to_handle_at(int directory, const char* path, struct file_handle* handle, int* mount, int flags) {
	if (processLockDepth || threadLockDepth || credentialLockDepth) ++lockedNativeCalls;
	if (auto gate = nativeGate.exchange(nullptr)) gate->enter();
	return __real_name_to_handle_at(directory, path, handle, mount, flags);
}
extern "C" int __real_close(int);
extern "C" int __wrap_close(int descriptor) {
	if (processLockDepth || threadLockDepth || credentialLockDepth) ++lockedReleases;
	return __real_close(descriptor);
}

// Bounded scheduler seam for the real fork snapshot's prepared task release.
// Posting performs no allocation and draining occurs after native locks exit.
static std::array<std::unique_ptr<PreparedKernelWork>, 32> preparedCleanup;
std::unique_ptr<PreparedKernelWork> Thread::prepareKernelCleanup(std::function<void()> work) {
	return std::make_unique<PreparedKernelWork>(std::move(work));
}
void Thread::postKernelCleanup(std::unique_ptr<PreparedKernelWork> work) noexcept {
	if (processLockDepth || threadLockDepth || credentialLockDepth) ++lockedReleases;
	for (auto& slot : preparedCleanup) if (!slot) { slot = std::move(work); return; }
	std::terminate();
}
static void drainPreparedCleanup() {
	for (auto& slot : preparedCleanup) if (slot) Thread::runPrepared(std::move(slot));
}
static constexpr uint32_t NOTE_EXEC = 1;
#include PROCESS_FILESYSTEM_LIFECYCLE

namespace {
struct Task {
	dtape_task_t value{};
	Task(uint32_t uid = 101, uint32_t gid = 201) {
		pthread_mutexattr_t attributes;
		require(pthread_mutexattr_init(&attributes) == 0 &&
			pthread_mutexattr_settype(&attributes, PTHREAD_MUTEX_ERRORCHECK) == 0 &&
			pthread_mutex_init(&value.xnu_task.lock, &attributes) == 0, "real task credential lock");
		pthread_mutexattr_destroy(&attributes);
		value.references = 1;
		dtape_task_initialize_credentials(&value, nullptr);
		value.credentials = {uid + 1, uid, uid + 2, gid + 1, gid, gid + 2};
	}
	~Task() { drainPreparedCleanup(); pthread_mutex_destroy(&value.xnu_task.lock); }
};
PathContext context(FilesystemAuthority authority) {
	PathContext output; okay(PathContext::create(authority, output), "retained context"); return output;
}
bool same(const DevelopmentHandle& a, const DevelopmentHandle& b) {
	return a.process == b.process && a.attachment == b.attachment && a.serial == b.serial;
}
size_t descriptors() {
	DIR* directory = opendir("/proc/self/fd"); require(directory != nullptr, "descriptor inventory");
	size_t result = 0;
	while (auto entry = readdir(directory)) if (entry->d_name[0] != '.') ++result;
	closedir(directory); return result;
}
std::string readHandle(Process& process, const std::shared_ptr<Thread>& thread, const DevelopmentHandle& handle) {
	std::vector<uint8_t> output;
	okay(process.developmentFilesystemRead(thread, handle, 0, 100, output), "read managed handle");
	return {output.begin(), output.end()};
}
void closeHandle(Process& process, const std::shared_ptr<Thread>& thread, const DevelopmentHandle& handle) {
	okay(process.developmentFilesystemClose(thread, handle), "close managed handle");
}

void nativePathNamespace(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "native-path-namespace");
	StartupFilesystem legacy({}, {}, {}, nullptr);
	check(legacy.source() == StartupFilesystem::Source::Legacy, "real startup constructor positively selects Legacy namespace");
	Task task; Process process(&task.value); auto thread = process.addThread();
	uint32_t capabilities = 97;
	okay(process.readonlyFilesystemCapabilities(thread, legacy, capabilities), "negotiate authenticated Legacy dispatch");
	check(capabilities == (DSERVER_READONLY_FILESYSTEM_CAP_PATH_STAT_DISPATCH | DSERVER_READONLY_FILESYSTEM_CAP_CWD | DSERVER_READONLY_FILESYSTEM_CAP_OPEN_DISPATCH | DSERVER_READONLY_FILESYSTEM_CAP_OWNED_PIPE_DISPATCH) &&
		process.readonlyFilesystemStatus(thread) == -ENXIO,
		"Legacy advertises namespace/cwd dispatch and retains selected-transport refusal");
	ReadonlyDescriptorDisposition route = ReadonlyDescriptorDisposition::Managed;
	darling_recorded_path_stat output{}; output.kind = 93; output.fields.inode = 94;
	okay(process.readonlyFilesystemPathStatDispatch(thread, legacy, "relative", PathFinalSymlink::Retain, route, output),
		"authenticated Legacy relative path dispatch");
	check(route == ReadonlyDescriptorDisposition::Native && output.kind == 0 && output.fields.inode == 0,
		"positive Legacy selection returns Native with empty metadata");
	for (uint32_t request : {DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR,
        DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR, DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR,
        DSERVER_READONLY_FILESYSTEM_CWD_NATIVE_ONLY, DSERVER_READONLY_FILESYSTEM_CWD_ROUTE_QUERY}) {
        route = ReadonlyDescriptorDisposition::Managed;
        const std::string path = request <= DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR ? "relative" : "";
        check(process.readonlyFilesystemCwd(thread, legacy, request, path, route) == 0 &&
            route == ReadonlyDescriptorDisposition::Native,
            "real Legacy owner positively selects native cwd operation without a development attachment");
    }
    route = ReadonlyDescriptorDisposition::Managed;
    check(process.readonlyFilesystemCwd(thread, legacy, 99, "", route) == -EINVAL &&
        process.readonlyFilesystemCwd(thread, legacy, DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR, "x", route) == -EINVAL &&
        process.readonlyFilesystemCwd(thread, legacy, DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR, "", route) == -EINVAL &&
        route == ReadonlyDescriptorDisposition::Managed,
        "invalid cwd operations and path shapes preserve the caller route");
    okay(process.readonlyFilesystemPathStatCwd(thread, legacy, "relative", PathFinalSymlink::Follow, route, output),
        "cwd-aware stat also requires explicit Legacy selection");
    check(route == ReadonlyDescriptorDisposition::Native && output.kind == 0,
        "cwd-aware Native result supplies no managed metadata");
	FD native(open("/dev/null", O_RDONLY | O_CLOEXEC));
	require(native.fd() >= 0, "native descriptor dispatch fixture");
	route = ReadonlyDescriptorDisposition::Managed;
	check(process.readonlyFilesystemClassifyDispatch(thread, legacy, native.fd(), route) == 0 &&
		route == ReadonlyDescriptorDisposition::Native,
		"explicit Legacy selection classifies a retained native descriptor");
	uint32_t pipeAccess = 99;
	check(process.readonlyFilesystemClassifyOwnedPipe(thread, legacy, native.fd(), route, pipeAccess) == 0 &&
		route == ReadonlyDescriptorDisposition::Native && pipeAccess == 0,
		"typed pipe dispatch preserves explicit Legacy selection with no pipe direction");
	route = ReadonlyDescriptorDisposition::Managed; pipeAccess = 99;
	check(process.readonlyFilesystemClassifyOwnedPipe(thread, legacy, -1, route, pipeAccess) == -EBADF &&
		route == ReadonlyDescriptorDisposition::Managed && pipeAccess == 99,
		"typed pipe dispatch preserves both outputs for an invalid descriptor");
	uint32_t nodeKind = 99;
	check(process.readonlyFilesystemClassifyNode(thread, legacy, native.fd(), route, nodeKind, pipeAccess) == 0 &&
		route == ReadonlyDescriptorDisposition::Native && nodeKind == 0 && pipeAccess == 0,
		"directory-aware classifier preserves Legacy native routing without a managed kind or access grant");
	route = ReadonlyDescriptorDisposition::Managed; nodeKind = pipeAccess = 99;
	check(process.readonlyFilesystemClassifyNode(thread, legacy, -1, route, nodeKind, pipeAccess) == -EBADF &&
		route == ReadonlyDescriptorDisposition::Managed && nodeKind == 99 && pipeAccess == 99,
		"directory-aware classifier leaves every output untouched for a closed descriptor");
	route = ReadonlyDescriptorDisposition::Managed;
	check(process.readonlyFilesystemClassifyDispatch(thread, legacy, -1, route) == -EBADF &&
		route == ReadonlyDescriptorDisposition::Managed,
		"invalid descriptor leaves namespace dispatch output unchanged");
	StartupFilesystem retained(std::move(legacy));
	route = ReadonlyDescriptorDisposition::Managed; output.kind = 93;
	check(process.readonlyFilesystemPathStatDispatch(thread, legacy, "/missing", PathFinalSymlink::Follow, route, output) == -ENXIO &&
		route == ReadonlyDescriptorDisposition::Managed && output.kind == 93,
		"empty moved-from startup owner never authorizes native fallback");
	check(process.readonlyFilesystemClassifyDispatch(thread, legacy, native.fd(), route) == -ENXIO &&
		route == ReadonlyDescriptorDisposition::Managed,
		"descriptor dispatch also requires the retained startup owner");
	auto foreignThread = std::make_shared<Thread>(); foreignThread->identity = thread->identity;
	check(process.readonlyFilesystemPathStatDispatch(foreignThread, retained, "/x", PathFinalSymlink::Follow, route, output) == -ESRCH,
		"matching numeric thread identity does not authenticate namespace selection");
	thread->_dead = true; capabilities = 97;
	check(process.readonlyFilesystemCapabilities(thread, retained, capabilities) == -ESRCH && capabilities == 97,
		"dead Thread cannot negotiate namespace capabilities");
	thread->_dead = false; process._pendingExecAttempts.emplace(1, nullptr);
	check(process.readonlyFilesystemPathStatDispatch(thread, retained, "/x", PathFinalSymlink::Follow, route, output) == -EBUSY,
		"pending image replacement refuses namespace routing");
	process._pendingExecAttempts.clear();
	check(process.readonlyFilesystemPathStatDispatch(thread, retained, "", PathFinalSymlink::Follow, route, output) == -EINVAL &&
		process.readonlyFilesystemPathStatDispatch(thread, retained, "relative", PathFinalSymlink::Reject, route, output) == -EINVAL &&
		process.readonlyFilesystemPathStatDispatch(thread, retained, std::string(readonlyDescriptorPathCapacity, 'x'), PathFinalSymlink::Follow, route, output) == -ENAMETOOLONG &&
		route == ReadonlyDescriptorDisposition::Managed && output.kind == 93,
		"invalid namespace operands preserve route and metadata");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "native conflict authority");
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "attach development namespace conflict");
	check(process.readonlyFilesystemCapabilities(thread, retained, capabilities) == -EOPNOTSUPP && capabilities == 97,
		"ordinary attachment without reporting cannot negotiate development stat");
	check(process.readonlyFilesystemPathStatDispatch(thread, retained, "/x", PathFinalSymlink::Follow, route, output) == -EOPNOTSUPP,
		"a Legacy owner cannot override an attached development namespace");
	okay(process.detachDevelopmentFilesystem(), "retire development namespace conflict");
	check(process.readonlyFilesystemPathStatDispatch(thread, retained, "/x", PathFinalSymlink::Follow, route, output) == -EOPNOTSUPP &&
		route == ReadonlyDescriptorDisposition::Managed && output.kind == 93,
		"detached development state cannot manufacture positive native provenance");
	okay(authority.close(), "close native conflict authority");
}

void retainedCwdPublication(const std::string& base, ComponentVolume config) {
    Fixture fixture(base, "cwd-publication");
    fixture.dir("first"); fixture.dir("first/nested"); fixture.file("first/nested/value", "FIRST");
    fixture.dir("second"); fixture.dir("second/nested"); fixture.file("second/nested/value", "SECOND");
    FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "cwd publication authority");
    Task task; Process process(&task.value); auto thread = process.addThread();
    okay(process.attachDevelopmentFilesystem(context(authority), 0022), "cwd publication attachment");
    okay(process.developmentFilesystemChdir(thread, "/first"), "initial retained cwd");
    ProcessOperation captured;
    okay(process._selectDevelopmentFilesystem(thread, nullptr, captured), "capture cwd with operation credentials");
    okay(process.developmentFilesystemChdir(thread, "/second"), "change cwd after entry snapshot");
    okay(process._changeFilesystemDirectory(captured, "nested", false, nullptr, false),
        "concurrent chdir resolves from its retained entry snapshot");
    DevelopmentHandle value;
    okay(process.developmentFilesystemOpen(thread, "value", DataAccess::Read, false, value), "inspect committed retained cwd");
    check(readHandle(process, thread, value) == "FIRST", "last commit does not combine a new cwd with an old pathname selection");
    closeHandle(process, thread, value);
    captured = {};
    okay(process._selectDevelopmentFilesystem(thread, nullptr, captured), "capture cwd before image epoch change");
    ++process._lastExecAttempt;
    check(process._changeFilesystemDirectory(captured, "/second", false, nullptr, false) == -ESTALE &&
        process._clearFilesystemThreadDirectory(captured, false) == -ESTALE,
        "replaced image epoch prevents cwd publication and thread reset");
    captured = {};
    okay(process._selectDevelopmentFilesystem(thread, nullptr, captured), "capture cwd before Thread retirement");
    thread->_dead = true;
    check(process._changeFilesystemDirectory(captured, "/second", false, nullptr, false) == -ESRCH &&
        process._clearFilesystemThreadDirectory(captured, false) == -ESRCH,
        "dead authenticated Thread cannot publish cwd or clear an override");
    thread->_dead = false;
    check(process._changeFilesystemDirectory(captured, "/second", false, nullptr, true) == -EOPNOTSUPP &&
        process._clearFilesystemThreadDirectory(captured, true) == -EOPNOTSUPP,
        "shared cwd helpers cannot invent selected startup admission");
    okay(process.developmentFilesystemOpen(thread, "value", DataAccess::Read, false, value), "inspect cwd after refused publication");
    check(readHandle(process, thread, value) == "FIRST", "every refused cwd publication preserves the retained anchor");
    closeHandle(process, thread, value); captured = {};
    okay(process.detachDevelopmentFilesystem(), "retire cwd publication attachment");
    okay(authority.close(), "close cwd publication authority");
}

void directoryProjectionControls() {
	std::string name(255, 'n');
	darling_recorded_dirent value{UINT32_MAX, 41, DARLING_RECORDED_KIND_REGULAR, name.size(),
		reinterpret_cast<const uint8_t*>(name.data())};
	std::vector<uint8_t> output(1100, 0x5a), before = output;
	size_t size = 777;
	check(darling_recorded_dirent_encode(DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY,
		&value, output.data(), output.size(), &size) == 0 && size == 264 &&
		output[0] == 255 && output[3] == 255 && output[4] == 8 && output[5] == 1 &&
		output[6] == 8 && output[7] == 255 && !std::memcmp(output.data() + 8, name.data(), name.size()) &&
		output[263] == 0 && output[264] == 0x5a,
		"legacy directory records preserve maximum name and inode widths, four-byte alignment and guard bytes");
	value.file_id = UINT64_C(0x100000007); output = before; size = 777;
	check(darling_recorded_dirent_encode(DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY,
		&value, output.data(), output.size(), &size) == DARLING_RECORDED_DIRENT_OVERFLOW &&
		size == 777 && output == before, "legacy inode overflow refuses before any directory output");
	value.kind = DARLING_RECORDED_KIND_DIRECTORY;
	check(darling_recorded_dirent_encode(DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE,
		&value, output.data(), output.size(), &size) == 0 && size == 280 && output[0] == 7 &&
		output[4] == 1 && output[8] == 41 && output[16] == 24 && output[17] == 1 &&
		output[18] == 255 && output[19] == 0 && output[20] == 4 &&
		!std::memcmp(output.data() + 21, name.data(), name.size()) &&
		output[276] == 0 && output[279] == 0 && output[280] == 0x5a,
		"wide directory records preserve wide identity, next cookie, public offsets, terminator and zero padding");
	output = before; size = 777;
	check(darling_recorded_dirent_encode(DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE,
		&value, output.data(), 279, &size) == DARLING_RECORDED_DIRENT_NO_SPACE &&
		size == 777 && output == before, "an undersized directory record destination remains untouched");
	value.file_id = 1; value.name_length = 256;
	check(darling_recorded_dirent_size(DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY,
		&value, &size) == DARLING_RECORDED_DIRENT_OVERFLOW && size == 777,
		"legacy name-length overflow is checked before reading name bytes");
	value.name_length = name.size(); value.next_cookie = UINT64_MAX;
	check(darling_recorded_dirent_size(DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE,
		&value, &size) == DARLING_RECORDED_DIRENT_OVERFLOW, "directory cookies must fit the public signed seek result");
	value.next_cookie = 1; value.kind = 99;
	check(darling_recorded_dirent_size(DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE,
		&value, &size) == DARLING_RECORDED_DIRENT_INVALID, "unsupported directory kinds cannot become public type values");
}

void immutableDirectoryMetadata(const std::string& base, ComponentVolume config) {
	config.readOnly = true;
	Fixture fixture(base, "immutable-directory-metadata");
	fixture.dir("empty"); fixture.dir("nested"); fixture.file("nested/leaf", "LEAF");
	fixture.file("first", "DATA"); fixture.alias("first", "hard"); fixture.symlink("link", "nested");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "immutable metadata authority");
	okay(authority.bindReadonlyGuestDevice(49152), "bind directory reporting identity");
	RecordedReference root, nested, regular;
	okay(authority.root(root), "immutable metadata root");
	okay(authority.lookup(root, "nested", credentials(), nested), "immutable nested directory");
	okay(authority.lookup(root, "first", credentials(), regular), "immutable regular object");
	std::vector<ReadonlyDirectoryEntry> entries; uint64_t total = 77;
	okay(authority.directoryEntries(root, 0, 100, entries, total), "recorded root enumeration");
	check(total == 7 && entries.size() == 7 && entries[0].name == "." && entries[1].name == ".." &&
		entries[2].name == "empty" && entries[3].name == "first" && entries[4].name == "hard" &&
		entries[5].name == "link" && entries[6].name == "nested",
		"immutable enumeration contains rooted dot entries and exactly the immediate graph edges in stable name order");
	const uint64_t rootIdentity = status(authority, root).readOnlyGuestIdentity->fileId;
	check(entries[0].fileId == rootIdentity && entries[1].fileId == rootIdentity &&
		entries[3].fileId == entries[4].fileId && entries[3].kind == Kind::Regular &&
		entries[5].kind == Kind::Symlink && entries[6].kind == Kind::Directory,
		"dot, hard-link and typed child identities agree with selected immutable objects");
	for (const auto& entry : entries) {
		RecordedReference object;
		if (entry.name == "." || entry.name == "..") object = root;
		else okay(authority.lookup(root, entry.name, credentials(), object), "entry identity lookup");
		const auto observed = status(authority, object);
		check(entry.fileId == observed.readOnlyGuestIdentity->fileId && entry.kind == observed.metadata.kind,
			"enumerated identity and type match the same authority stat");
	}
	okay(authority.directoryEntries(nested, 0, 10, entries, total), "nested graph enumeration");
	check(total == 3 && entries.size() == 3 && entries[1].fileId == rootIdentity &&
		entries[2].name == "leaf", "nested dot-dot is the actual recorded parent and descendants are not flattened");
	okay(authority.directoryEntries(root, 3, 2, entries, total), "bounded graph slice");
	check(total == 7 && entries.size() == 2 && entries[0].name == "first" && entries[1].name == "hard",
		"bounded entry positions preserve the immutable order across batches");
	okay(authority.directoryEntries(root, 7, 100, entries, total), "graph EOF");
	check(entries.empty() && total == 7, "an exact graph end position returns an empty batch");
	entries.push_back({77, Kind::Regular, "sentinel"}); total = 88;
	check(authority.directoryEntries(root, 8, 1, entries, total) == -EINVAL && total == 88 &&
		entries.size() == 1 && entries[0].name == "sentinel",
		"positions beyond the immutable directory preserve output and count");
	check(authority.directoryEntries(regular, 0, 1, entries, total) == -ENOTDIR &&
		authority.directoryEntries({}, 0, 1, entries, total) == -EBADF && entries[0].name == "sentinel",
		"graph enumeration refuses non-directory and foreign retained operands");
	darling_recorded_statfs volumeStatus{}, regularStatus{};
	okay(authority.filesystemStatus(root, volumeStatus), "selected filesystem metadata");
	okay(authority.filesystemStatus(regular, regularStatus), "same selected volume through regular object");
	check(darling_recorded_statfs_valid_transport(&volumeStatus) &&
		volumeStatus.present == (DARLING_RECORDED_STATFS_REQUIRED | DARLING_RECORDED_STATFS_FILES) &&
		volumeStatus.files == 6 && volumeStatus.fsid0 == 49152 && volumeStatus.fsid1 == 0 &&
		volumeStatus.flags == DARLING_RECORDED_STATFS_READONLY &&
		regularStatus.present == volumeStatus.present && regularStatus.files == volumeStatus.files &&
		regularStatus.fsid0 == volumeStatus.fsid0 && !std::strcmp(reinterpret_cast<char*>(volumeStatus.type_name), "recorded") &&
		!std::strcmp(reinterpret_cast<char*>(volumeStatus.mount_name), "/") &&
		!std::strcmp(reinterpret_cast<char*>(volumeStatus.source_name), "recorded:a1000000000000000000000000000000"),
		"filesystem metadata reports logical identity, unique object count and names without backing capacity claims");
	auto invalid = volumeStatus; invalid.blocks = 1;
	check(!darling_recorded_statfs_valid_transport(&invalid), "absent filesystem capacity cannot carry invented nonzero data");
	invalid = volumeStatus; invalid.present |= UINT32_C(0x80000000);
	check(!darling_recorded_statfs_valid_transport(&invalid), "unknown filesystem availability bits are refused");
	invalid = volumeStatus; invalid.type_name[invalid.type_name_length] = 'x';
	check(!darling_recorded_statfs_valid_transport(&invalid), "filesystem names require a canonical unused zero tail");
	root.reset(); nested.reset(); regular.reset(); entries.clear();
	okay(authority.close(), "immutable metadata close");
	for (bool readonly : {false, true}) {
		Fixture unavailable(base, readonly ? "unbound-directory-metadata" : "mutable-directory-metadata");
		config.readOnly = readonly;
		FilesystemAuthority absent; okay(unavailable.admit(absent, {}, config), "metadata refusal authority");
		RecordedReference retained; okay(absent.root(retained), "metadata refusal root");
		darling_recorded_statfs unchanged = volumeStatus;
		entries = {{77, Kind::Regular, "sentinel"}}; total = 88;
		const int expected = readonly ? -ENODATA : -EOPNOTSUPP;
		check(absent.directoryEntries(retained, 0, 1, entries, total) == expected &&
			absent.filesystemStatus(retained, unchanged) == expected && entries[0].name == "sentinel" &&
			total == 88 && unchanged.present == volumeStatus.present && unchanged.files == volumeStatus.files,
			"mutable or unreported authorities cannot synthesize selected directory or filesystem metadata");
		retained.reset(); okay(absent.close(), "metadata refusal close");
	}
}

void directoryAdmissionAndPaths(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "directory-read-paths");
	fixture.dir("read-only", metadata(Kind::Directory, 101, 201, 0400));
	fixture.dir("search-only", metadata(Kind::Directory, 101, 201, 0100));
	fixture.dir("parent"); fixture.dir("parent/child"); fixture.symlink("alias", "parent/child");
	fixture.file("regular", "DATA");
	std::string longDirectory;
	for (unsigned index = 0; index < 5; ++index) {
		if (!longDirectory.empty()) longDirectory += '/';
		longDirectory += "part" + std::to_string(index) + std::string(220, 'x');
		fixture.dir(longDirectory);
	}
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "directory admission authority");
	RecordedReference root, readable, searchable, regular, output;
	okay(authority.root(root), "directory admission root");
	okay(authority.lookup(root, "read-only", credentials(), readable), "retained readable directory");
	okay(authority.lookup(root, "search-only", credentials(), searchable), "retained searchable directory");
	okay(authority.lookup(root, "regular", credentials(), regular), "retained regular control");
	auto effectiveOwner = credentials(999, 999); effectiveOwner.effectiveUid = 101; effectiveOwner.effectiveGid = 201;
	check(authority.accessRetained(readable, effectiveOwner, R_OK) == -EACCES &&
		authority.openDirectoryRetained(readable, effectiveOwner, output) == 0 &&
		status(authority, output).key == status(authority, readable).key,
		"directory read admission uses effective ownership while access keeps real ownership");
	auto realOwner = credentials(); realOwner.effectiveUid = 999; realOwner.effectiveGid = 999;
	const auto retainedKey = status(authority, output).key;
	check(authority.openDirectoryRetained(readable, realOwner, output) == -EACCES &&
		status(authority, output).key == retainedKey,
		"real ownership cannot grant directory read and a failed open preserves its prior output");
	PathContext paths = context(authority), candidate;
	check(paths.withCurrentDirectory(readable, effectiveOwner, candidate) == -EACCES &&
		authority.openDirectoryRetained(searchable, credentials(), output) == -EACCES,
		"read admission and retained fchdir search permission remain independent");
	check(authority.openDirectoryRetained(regular, credentials(), output) == -ENOTDIR &&
		status(authority, output).key == retainedKey,
		"a regular reference cannot acquire a directory description");
	require(fchmodat(fixture.root.fd(), "read-only", 0100, 0) == 0, "restrict native directory read");
	check(authority.openDirectoryRetained(readable, credentials(), output) == -EACCES,
		"recorded directory read permission cannot bypass the ordinary native permission check");
	require(fchmodat(fixture.root.fd(), "read-only", 0700, 0) == 0, "restore native directory fixture mode");
	std::string path = "unchanged";
	check(authority.directoryPath(root, 1, path) == -ENAMETOOLONG && path == "unchanged" &&
		authority.directoryPath(root, 2, path) == 0 && path == "/",
		"canonical root path counts its terminating NUL and preserves output on overflow");
	PathSelection selected;
	okay(PathResolver(paths).resolve("/alias", credentials(), {}, selected), "resolve final directory symlink");
	check(authority.directoryPath(selected.object, 1024, path) == 0 && path == "/parent/child",
		"directory path comes from retained authority parents rather than input alias spelling");
	path = "unchanged";
	check(authority.directoryPath(regular, 1024, path) == -ENOTDIR && path == "unchanged",
		"directory path helper refuses a regular object without output replacement");
	okay(PathResolver(paths).resolve("/" + longDirectory, credentials(), {}, selected), "retain long directory path");
	check(authority.directoryPath(selected.object, 1024, path) == -ENAMETOOLONG && path == "unchanged" &&
		authority.directoryPath(selected.object, 4098, path) == 0 && path == "/" + longDirectory,
		"a valid authority path beyond public F_GETPATH capacity fails before output");
	selected = {}; paths = {}; candidate = {}; root.reset(); readable.reset(); searchable.reset(); regular.reset(); output.reset();
	okay(authority.close(), "directory admission authority close");
}

void retainedDirectoryCwdAndRetirement(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "retained-directory-cwd");
	fixture.dir("first", metadata(Kind::Directory, 101, 201, 0700)); fixture.file("first/value", "FIRST");
	fixture.dir("second"); fixture.file("second/value", "SECOND");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "retained directory authority");
	Task task; Process process(&task.value); auto thread = process.addThread(), sibling = process.addThread(2, 12);
	okay(process.attachDevelopmentFilesystem(context(authority), 0022, 3), "retained directory attachment");
	DevelopmentHandle directory, value;
	okay(process.developmentFilesystemOpenDirectory(thread, "/first", false, directory), "retain first directory reference");
	ProcessOperation operation;
	okay(process._selectDevelopmentFilesystem(thread, &directory, operation), "sample retained directory credentials");
	RecordedReference opened;
	okay(process.capturedDirectoryRead(operation, opened), "admit retained directory read");
	okay(process.developmentFilesystemChdir(thread, "/second"), "move process cwd after directory admission");
	okay(process._changeFilesystemDirectoryReference(operation, true, false), "publish retained thread cwd without pathname reopen");
	okay(process.developmentFilesystemOpen(thread, "value", DataAccess::Read, false, value), "thread retained cwd value");
	check(readHandle(process, thread, value) == "FIRST", "retained fchdir chooses its original directory after process cwd changes");
	closeHandle(process, thread, value);
	okay(process.developmentFilesystemOpen(sibling, "value", DataAccess::Read, false, value), "sibling process cwd value");
	check(readHandle(process, sibling, value) == "SECOND", "retained thread cwd leaves a sibling's process cwd unchanged");
	closeHandle(process, sibling, value);
	okay(process.developmentFilesystemClearThreadDirectory(thread), "clear retained thread override");
	operation = {};
	task.value.credentials.effective_uid = 999;
	okay(process._selectDevelopmentFilesystem(thread, &directory, operation), "sample changed effective credentials for retained fchdir");
	RecordedStatus retained;
	okay(process.capturedStatus(operation, retained), "inspect directory retained across credential change");
	check(process._changeFilesystemDirectoryReference(operation, false, false) == -EACCES &&
		status(authority, opened).key == retained.key,
		"fresh fchdir search checks current effective credentials while retaining the open object");
	task.value.credentials.effective_uid = 101;
	operation = {};
	okay(process._selectDevelopmentFilesystem(thread, &directory, operation), "capture retained directory after permission denial");
	okay(authority.chmod(opened, credentials(), 0400), "remove recorded directory search after open");
	check(process._changeFilesystemDirectoryReference(operation, false, false) == -EACCES,
		"a directory read grant does not retain a stale search permission for fchdir");
	okay(authority.chmod(opened, credentials(), 0700), "restore recorded directory search");
	++process._lastExecAttempt;
	check(process._changeFilesystemDirectoryReference(operation, false, false) == -ESTALE,
		"image epoch changes refuse retained-directory cwd publication");
	--process._lastExecAttempt;
	thread->_dead = true;
	check(process._changeFilesystemDirectoryReference(operation, false, false) == -ESRCH,
		"retired Thread refuses retained-directory cwd publication");
	thread->_dead = false;
	check(process._changeFilesystemDirectoryReference(operation, false, true) == -EOPNOTSUPP,
		"retained-directory component controls cannot manufacture selected startup admission");
	okay(process.developmentFilesystemOpen(thread, "value", DataAccess::Read, false, value), "inspect cwd after retained publication failures");
	check(readHandle(process, thread, value) == "SECOND", "failed retained fchdir preserves the prior process cwd");
	closeHandle(process, thread, value); operation = {}; opened.reset();
	std::weak_ptr<DirectoryOpenDescription> observed;
	FD writer = process.retirementOnlyDirectoryLease(directory, observed);
	FD alias(dup(writer.fd())); require(alias.fd() >= 0, "directory lease duplicate");
	check(!observed.expired() && process.readonlyFilesystemDescriptorCwd(thread, writer.fd(),
		DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR) == -EOPNOTSUPP && !observed.expired(),
		"directory lease shape does not bypass admission and refusal preserves the existing owner");
	writer = FD{}; process.dispatchRetirementOnlyHangup();
	check(!observed.expired(), "a remaining directory alias retains its shared description");
	alias = FD{}; process.dispatchRetirementOnlyHangup();
	check(observed.expired(), "last directory lease hangup retires its typed description through the existing table");
	okay(process.detachDevelopmentFilesystem(), "retained directory detach");
	okay(authority.close(), "retained directory authority close");
}

void regularNonblockingCompatibility(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "regular-nonblocking-compatibility"); fixture.file("data", "DATA");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "regular status compatibility authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "regular status compatibility attachment");
	DevelopmentHandle original, alias;
	okay(process.developmentFilesystemOpen(thread, "/data", DataAccess::Read, false, original), "regular description for status compatibility");
	okay(process.developmentFilesystemDuplicate(thread, original, alias), "shared regular description alias");
	okay(process.withPreparedDescription(thread, original, [&](Process::PreparedDescriptionControl& prepared) {
		prepared.initialNonblocking(true);
		OpenDescriptionStatus status;
		okay(prepared.status(status), "old prepared status with nonblocking initial open");
		check(status.flags == DescriptionFlags::None && prepared.nonblocking(),
			"old prepared status exposes only its historical APPEND view");
	}), "seed new open flag without altering old providers");
	okay(process.developmentFilesystemSetStatusFlags(thread, alias, DescriptionFlags::Append), "old flag mutation through shared alias");
	std::vector<uint8_t> result;
	okay(process.developmentFilesystemReadSequential(thread, alias, 2, result), "old regular read with new nonblocking status");
	okay(process.withPreparedDescription(thread, original, [&](Process::PreparedDescriptionControl& prepared) {
		OpenDescriptionStatus status;
		okay(prepared.status(status), "old shared description status after read");
		check(prepared.nonblocking() && status.flags == DescriptionFlags::Append && status.offset == 2 && result == bytes("DA"),
			"old alias read and APPEND mutation preserve NONBLOCK and the shared cursor");
	}), "observe old provider compatibility");
	okay(process.developmentFilesystemSetStatusFlags(thread, original, DescriptionFlags::None), "clear old APPEND status");
	okay(process.withPreparedDescription(thread, alias, [&](Process::PreparedDescriptionControl& prepared) {
		OpenDescriptionStatus status;
		okay(prepared.status(status), "old alias status after clearing APPEND");
		check(prepared.nonblocking() && status.flags == DescriptionFlags::None && status.offset == 2,
			"clearing old status flags preserves the separately shared NONBLOCK bit");
	}), "inspect shared nonblocking compatibility");
	closeHandle(process, thread, original); closeHandle(process, thread, alias);
	okay(process.detachDevelopmentFilesystem(), "regular status compatibility detach");
	okay(authority.close(), "regular status compatibility authority close");
}

void readonlyTransportRefusals(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "readonly-transport-refusal");
	fixture.file("data", "DATA", metadata(Kind::Regular, 101, 201, 0400));
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "readonly refusal authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	FD writer;
	auto pipe = InertPipe::create(writer);
	FD output(open("/dev/null", O_RDONLY | O_CLOEXEC));
	require(output.fd() >= 0, "readonly refusal output sentinel");
	const int originalOutput = output.fd();
	ReadonlyDescriptorMetadata info{7, 8, 9, 10, 11, 12, 13};
	check(process.readonlyFilesystemOpenCwd(thread, "relative", output, info, PathFinalSymlink::Follow) == -ENXIO &&
		process.readonlyFilesystemOpenCwd(thread, "", output, info, PathFinalSymlink::Follow) == -EINVAL &&
		process.readonlyFilesystemOpenCwd(thread, "relative", output, info, PathFinalSymlink::Retain) == -EINVAL &&
		output.fd() == originalOutput && info.kind == 7 && info.uid == 8,
		"cwd-open validates its own path contract and preserves refused outputs");
	OpenDescriptionStatus description{71, DataAccess::Write, DescriptionFlags::Append};
	darling_recorded_regular_stat statValues{}; statValues.inode = 93;
	darling_recorded_path_stat typedValues{}; typedValues.kind = 93;
	uint64_t offset = 72;
	std::vector<uint8_t> bytes{0x5a};
	check(process.readonlyFilesystemStatus(thread) == -ENXIO &&
		process.readonlyFilesystemOpen(thread, "/data", output, info) == -ENXIO &&
		process.readonlyFilesystemReadAt(thread, writer.fd(), 0, 4, bytes) == -ENXIO &&
		process.readonlyFilesystemRead(thread, writer.fd(), 4, bytes) == -ENXIO &&
		process.readonlyFilesystemSeek(thread, writer.fd(), 0, SeekOrigin::Begin, offset) == -ENXIO &&
		process.readonlyFilesystemDescriptionStatus(thread, writer.fd(), info, description) == -ENXIO &&
		process.readonlyFilesystemRegularStat(thread, writer.fd(), statValues) == -ENXIO && statValues.inode == 93 &&
		process.readonlyFilesystemRegularPathStat(thread, "/data", statValues) == -ENXIO && statValues.inode == 93 &&
		process.readonlyFilesystemPathStat(thread, "/data", PathFinalSymlink::Retain, typedValues) == -ENXIO && typedValues.kind == 93 &&
		process.readonlyFilesystemSetStatusFlags(thread, writer.fd(), DescriptionFlags::Append) == -ENXIO,
		"unattached Process cannot gain selected transport from a real writer or pathname");
	check(output.fd() == originalOutput && info.kind == 7 && info.contentRevision == 13 && bytes == std::vector<uint8_t>{0x5a} &&
		description.offset == 71 && description.access == DataAccess::Write && description.flags == DescriptionFlags::Append && offset == 72,
		"unattached readonly transport preserves all output owners and values");
	check(process.readonlyFilesystemOpenAt(thread, -1, "/data", 0, PathFinalSymlink::Follow, output, info) == -ENXIO &&
		process.readonlyFilesystemOpenAt(thread, -1, "data", 0, PathFinalSymlink::Follow, output, info) == -EBADF &&
		process.readonlyFilesystemStatAt(thread, -1, "/data", PathFinalSymlink::Follow, typedValues) == -ENXIO &&
		process.readonlyFilesystemStatAt(thread, -1, "data", PathFinalSymlink::Follow, typedValues) == -EBADF &&
		output.fd() == originalOutput && info.kind == 7 && typedValues.kind == 93,
		"new absolute operations skip the unused invalid dirfd while relative operations capture it");
	check(process.readonlyFilesystemOpenPath(thread, "data", 4, PathFinalSymlink::Follow, output, info) == -EINVAL &&
		process.readonlyFilesystemOpenPath(thread, "data", 0, PathFinalSymlink::Retain, output, info) == -EINVAL &&
		process.readonlyFilesystemStatAt(thread, writer.fd(), "data", PathFinalSymlink::Reject, typedValues) == -EINVAL,
		"typed open and stat keep separate option and final-link policy masks");
	std::string descriptorPath = "unchanged";
	uint32_t nodeKind = 91, nodeAccess = 92, nodeFlags = 93;
	check(process.readonlyFilesystemDescriptorPath(thread, writer.fd(), 0, descriptorPath) == -EINVAL &&
		process.readonlyFilesystemDescriptorPath(thread, writer.fd(), 1025, descriptorPath) == -EINVAL &&
		process.readonlyFilesystemDescriptorFlags(thread, writer.fd(), DSERVER_READONLY_FILESYSTEM_FLAGS_GET, 1,
			nodeKind, nodeAccess, nodeFlags) == -EINVAL &&
		process.readonlyFilesystemDescriptorFlags(thread, writer.fd(), DSERVER_READONLY_FILESYSTEM_FLAGS_SET, 4,
			nodeKind, nodeAccess, nodeFlags) == -EINVAL &&
		process.readonlyFilesystemDescriptorCwd(thread, writer.fd(), DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR) == -EINVAL &&
		descriptorPath == "unchanged" && nodeKind == 91 && nodeAccess == 92 && nodeFlags == 93,
		"typed descriptor bounds and operation masks refuse before publication with unchanged outputs");
	check(process.readonlyFilesystemOpen(thread, "", output, info) == -EINVAL &&
		process.readonlyFilesystemOpen(thread, "relative", output, info) == -EINVAL &&
		process.readonlyFilesystemOpen(thread, std::string("/a\0b", 4), output, info) == -EINVAL &&
		process.readonlyFilesystemOpen(thread, std::string(readonlyDescriptorPathCapacity, '/'), output, info) == -ENAMETOOLONG,
		"readonly path shape is bounded absolute text before any native resolution");
	check(process.readonlyFilesystemOpen(thread, "/data", output, info, PathFinalSymlink::Retain) == -EINVAL &&
		process.readonlyFilesystemOpen(thread, "/data", output, info, static_cast<PathFinalSymlink>(99)) == -EINVAL &&
		output.fd() == originalOutput && info.kind == 7 && info.contentRevision == 13,
		"readonly open rejects unsupported final-symlink policy before admission and preserves outputs");
	check(process.readonlyFilesystemReadAt(thread, writer.fd(), 0, readonlyDescriptorReadLimit + 1, bytes) == -EINVAL &&
		process.readonlyFilesystemRead(thread, writer.fd(), readonlyDescriptorReadLimit + 1, bytes) == -EINVAL &&
		process.readonlyFilesystemReadAt(thread, writer.fd(), UINT64_MAX, 1, bytes) == -EOVERFLOW &&
		process.readonlyFilesystemReadAt(thread, writer.fd(), INT64_MAX, 1, bytes) == -EOVERFLOW,
		"readonly positional read refuses excessive size and signed offset overflow");
	check(process.readonlyFilesystemReadAt(thread, -1, 0, 1, bytes) == -EBADF &&
		process.readonlyFilesystemReadAt(thread, output.fd(), 0, 1, bytes) == -EBADF &&
		process.readonlyFilesystemReadAt(thread, pipe->reader()->fd(), 0, 1, bytes) == -EBADF &&
		process.readonlyFilesystemRegularStat(thread, output.fd(), statValues) == -EBADF && statValues.inode == 93,
		"closed native descriptor regular descriptor and pipe reader supply no writer identity");
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "attach explicit refusal context");
	check(process.readonlyFilesystemStatus(thread) == -EOPNOTSUPP &&
		process.readonlyFilesystemOpen(thread, "/data", output, info) == -EOPNOTSUPP &&
		process.readonlyFilesystemReadAt(thread, writer.fd(), 0, 4, bytes) == -EOPNOTSUPP &&
		process.readonlyFilesystemRead(thread, writer.fd(), 4, bytes) == -EOPNOTSUPP &&
		process.readonlyFilesystemSeek(thread, writer.fd(), 0, SeekOrigin::Begin, offset) == -EOPNOTSUPP &&
		process.readonlyFilesystemDescriptionStatus(thread, writer.fd(), info, description) == -EOPNOTSUPP &&
		process.readonlyFilesystemRegularStat(thread, writer.fd(), statValues) == -EOPNOTSUPP && statValues.inode == 93 &&
		process.readonlyFilesystemRegularPathStat(thread, "/data", statValues) == -EOPNOTSUPP && statValues.inode == 93 &&
		process.readonlyFilesystemPathStat(thread, "/data", PathFinalSymlink::Follow, typedValues) == -EOPNOTSUPP && typedValues.kind == 93 &&
		process.readonlyFilesystemSetStatusFlags(thread, writer.fd(), DescriptionFlags::Append) == -EOPNOTSUPP,
		"a valid development authority cannot manufacture the closed startup identity");
	check(process.readonlyFilesystemStatus({}) == -ESRCH,
		"readonly status requires the actual registered Thread");
	auto stranger = std::make_shared<Thread>();
	check(process.readonlyFilesystemStatus(stranger) == -ESRCH,
		"an unregistered Thread cannot name an attached Process transport");
	process._pendingExecAttempts.emplace(1, nullptr);
	check(process.readonlyFilesystemStatus(thread) == -EBUSY,
		"pending exec refuses transport before any startup-origin decision");
	process._pendingExecAttempts.clear();
	process.lifetimeWriter.reset();
	check(process.readonlyFilesystemStatus(thread) == -ESRCH &&
		process.readonlyFilesystemReadAt(thread, writer.fd(), 0, 4, bytes) == -ESRCH &&
		process.readonlyFilesystemRegularStat(thread, writer.fd(), statValues) == -ESRCH && statValues.inode == 93,
		"native Process death refuses transport even before delayed registry cleanup");
	check(output.fd() == originalOutput && info.kind == 7 && info.contentRevision == 13 && bytes == std::vector<uint8_t>{0x5a},
		"all transport refusals preserve outputs without constructing a Server monitor");
}

void readonlyClassification(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "readonly-classification"); fixture.file("data", "DATA");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "classification authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	FD file(openat(fixture.root.fd(), "data", O_RDONLY | O_CLOEXEC));
	FD device(open("/dev/null", O_RDONLY | O_CLOEXEC));
	require(file.fd() >= 0 && device.fd() >= 0, "native classification regular and character file");
	FD writer; auto pipe = InertPipe::create(writer);
	ReadonlyDescriptorDisposition route = ReadonlyDescriptorDisposition::Managed;
	check(process.readonlyFilesystemClassify(thread, file.fd(), route) == 0 &&
		route == ReadonlyDescriptorDisposition::Native &&
		process.readonlyFilesystemClassify(thread, device.fd(), route) == 0 &&
		route == ReadonlyDescriptorDisposition::Native,
		"ordinary non-FIFO files have an explicit native disposition without selected attachment");
	route = ReadonlyDescriptorDisposition::Managed;
	check(process.readonlyFilesystemClassify(thread, writer.fd(), route) == -EBADF &&
		route == ReadonlyDescriptorDisposition::Managed &&
		process.readonlyFilesystemClassify(thread, pipe->reader()->fd(), route) == -EBADF &&
		route == ReadonlyDescriptorDisposition::Managed &&
		process.readonlyFilesystemClassify(thread, -1, route) == -EBADF &&
		route == ReadonlyDescriptorDisposition::Managed,
		"unknown FIFO endpoints and closed descriptors never become native fallback by refusal");
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "classification development attachment");
	DevelopmentHandle handle;
	okay(process.developmentFilesystemOpen(thread, "/data", DataAccess::Read, false, handle), "classification data grant");
	auto lease = process.retirementOnlyLease(handle);
	check(process.readonlyFilesystemClassify(thread, lease.fd(), route) == -EOPNOTSUPP &&
		route == ReadonlyDescriptorDisposition::Managed,
		"a known lease in an unselected context remains a terminal admission refusal");
	const std::string leasePath = "/proc/self/fd/" + std::to_string(lease.fd());
	FD reopenedReader(open(leasePath.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC));
	FD reopenedBoth(open(leasePath.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC));
	require(reopenedReader.fd() >= 0 && reopenedBoth.fd() >= 0, "native reopened endpoint controls");
	check(process.readonlyFilesystemClassify(thread, reopenedReader.fd(), route) == -EBADF &&
		process.readonlyFilesystemClassify(thread, reopenedBoth.fd(), route) == -EBADF &&
		route == ReadonlyDescriptorDisposition::Managed,
		"reopened read and read-write endpoints of a managed pipe never become native fallback");
	auto stranger = std::make_shared<Thread>();
	check(process.readonlyFilesystemClassify(stranger, file.fd(), route) == -ESRCH &&
		process.readonlyFilesystemClassify({}, file.fd(), route) == -ESRCH,
		"native classification still requires the actual registered live Thread");
	process._pendingExecAttempts.emplace(1, nullptr);
	check(process.readonlyFilesystemClassify(thread, file.fd(), route) == -EBUSY,
		"native classification does not override pending image admission");
	process._pendingExecAttempts.clear();
	process.lifetimeWriter.reset();
	check(process.readonlyFilesystemClassify(thread, file.fd(), route) == -ESRCH &&
		process.readonlyFilesystemClassify(thread, lease.fd(), route) == -ESRCH,
		"native Process retirement refuses classification for both descriptor routes");
}

void execStandardDescriptorObservations(const std::string& base, ComponentVolume config) {
	// Existing development table seams exercise classification and ownership;
	// they do not create selected startup origin, native-slot authority or an
	// execution. The live Bind/Admit caller supplies its own exact phase checks.
	Fixture fixture(base, "exec-standard-descriptors"); fixture.file("data", "DATA");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "standard descriptor authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "standard descriptor table");
	DevelopmentHandle regular, pipeSlot;
	okay(process.developmentFilesystemOpen(thread, "/data", DataAccess::Read, false, regular), "standard descriptor regular grant");
	okay(process.developmentFilesystemOpen(thread, "/data", DataAccess::Read, false, pipeSlot), "standard descriptor pipe slot");
	FD lease = process.retirementOnlyLease(regular), reader, writer;
	auto pipeLifetime = process.retirementOnlyNativePipe(pipeSlot, reader, writer);
	using Snapshot = ExecStandardDescriptors;
	using Kind = Snapshot::Kind;
	std::array<FD, 3> inputs{FD(fcntl(lease.fd(), F_DUPFD_CLOEXEC, 0)),
		FD(fcntl(writer.fd(), F_DUPFD_CLOEXEC, 0)), FD()};
	require(inputs[0].fd() >= 0 && inputs[1].fd() >= 0, "standard descriptor owned inputs");
	std::array<uint32_t, 3> flags{0, DSERVER_EXEC_STANDARD_CLOEXEC, 0};
	Snapshot::Observation observed;
	okay(Snapshot::observe(inputs, flags, observed), "inspect standard descriptor inputs outside locks");
	auto capture = [&](const Snapshot::Observation& value, uint64_t attempt, Snapshot& output) {
		std::shared_lock processLock(process._rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock); std::lock(processLock, threadLock);
		return process._captureExecStandardDescriptorsLocked(value, attempt, output);
	};
	Snapshot bound, repeated;
	okay(capture(observed, 17, bound), "bind table-backed standard observations");
	okay(capture(observed, 17, repeated), "repeat same phase observations");
	check(bound.slots()[0].kind == Kind::ReadonlyLease && bound.slots()[0].lease &&
		bound.slots()[0].description && bound.slots()[0].access == NativePipe::readAccess &&
		bound.slots()[1].kind == Kind::NativePipe && bound.slots()[1].nativePipe &&
		bound.slots()[1].access == NativePipe::writeAccess && bound.slots()[2].kind == Kind::Closed,
		"standard observations distinguish a managed proxy, owned native pipe and closed slot");
	check(bound.slots()[0].native.descriptorFlags == 0 &&
		bound.slots()[1].native.descriptorFlags == DSERVER_EXEC_STANDARD_CLOEXEC &&
		(fcntl(inputs[0].fd(), F_GETFD) & FD_CLOEXEC) && bound.sameObservation(repeated),
		"producer alias flags stay distinct from receiver CLOEXEC and exact phase retries agree");
	check(bound.matches(process._developmentFilesystem, process.eternalID(), regular.attachment, 0, 17) &&
		!bound.matches(process._developmentFilesystem, process.eternalID(), regular.attachment, 1, 17) &&
		!bound.matches(process._developmentFilesystem, process.eternalID(), regular.attachment, 0, 18),
		"standard observations bind the exact session, Process, image and attempt");
	check(capture(observed, 17, bound) == -EALREADY && bound.sameObservation(repeated),
		"classification cannot replace a populated immutable phase snapshot under native locks");
	Snapshot::Observation preserved = observed;
	inputs[2] = FD(-2);
	check(Snapshot::observe(inputs, flags, preserved) == -EINVAL &&
		preserved.slots[0].inode == observed.slots[0].inode && !preserved.slots[2].open,
		"invalid later optional descriptor preserves a previously observed result");
	inputs[2] = FD(); flags[2] = DSERVER_EXEC_STANDARD_CLOEXEC;
	check(Snapshot::observe(inputs, flags, preserved) == -EINVAL,
		"closed standard inputs cannot carry descriptor flags");
	flags[2] = 0; flags[0] = DSERVER_EXEC_STANDARD_CLOEXEC | 2;
	check(Snapshot::observe(inputs, flags, preserved) == -EINVAL,
		"unknown producer descriptor flags are refused");
	flags[0] = DSERVER_EXEC_STANDARD_CLOEXEC;
	Snapshot changedFlags;
	okay(Snapshot::observe(inputs, flags, observed), "observe changed alias flag");
	okay(capture(observed, 17, changedFlags), "capture changed alias flag");
	check(!bound.sameObservation(changedFlags), "same-phase comparison detects changed per-alias flags");
	flags[0] = 0;
	inputs[0] = FD(fcntl(lease.fd(), F_DUPFD_CLOEXEC, 0));
	okay(Snapshot::observe(inputs, flags, observed), "observe another proxy alias");
	Snapshot alias;
	okay(capture(observed, 17, alias), "capture same object through another alias");
	check(bound.sameObservation(alias), "descriptor numbers do not replace the retained kernel and table identities");
	FD file(openat(fixture.root.fd(), "data", O_RDONLY | O_CLOEXEC));
	int sockets[2]; require(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) == 0,
		"ordinary native socket control");
	FD socketPeer(sockets[1]);
	inputs = {FD(fcntl(file.fd(), F_DUPFD_CLOEXEC, 0)),
		FD(fcntl(fixture.root.fd(), F_DUPFD_CLOEXEC, 0)), FD(sockets[0])};
	flags = {};
	okay(Snapshot::observe(inputs, flags, observed), "observe ordinary native file directory and socket");
	Snapshot unsupported;
	okay(capture(observed, 17, unsupported), "record unsupported provenance without rejecting ordinary descriptors");
	check(unsupported.slots()[0].kind == Kind::UnsupportedNative &&
		unsupported.slots()[1].kind == Kind::UnsupportedNative &&
		unsupported.slots()[2].kind == Kind::UnsupportedNative &&
		!unsupported.slots()[0].lease && !unsupported.slots()[1].nativePipe,
		"ordinary files directories and sockets remain unprivileged observations without invented grants");
	inputs = {FD(fcntl(lease.fd(), F_DUPFD_CLOEXEC, 0)), FD(), FD()};
	okay(Snapshot::observe(inputs, flags, observed), "observe known proxy for a foreign table");
	Process foreign(&task.value); auto foreignThread = foreign.addThread();
	okay(foreign.attachDevelopmentFilesystem(context(authority), 0022), "foreign standard descriptor table");
	Snapshot foreignSnapshot;
	{
		std::shared_lock lock(foreign._rwlock, std::defer_lock);
		std::shared_lock threadLock(foreignThread->_rwlock, std::defer_lock); std::lock(lock, threadLock);
		okay(foreign._captureExecStandardDescriptorsLocked(observed, 17, foreignSnapshot), "classify foreign endpoint possession");
	}
	check(foreignSnapshot.slots()[0].kind == Kind::UnsupportedNative && !bound.sameObservation(foreignSnapshot),
		"endpoint possession cannot import another Process table's managed provenance");
	inputs = {};
	okay(Snapshot::observe(inputs, flags, observed), "observe three closed standard slots");
	Snapshot admitted;
	process._execImageSequence = 17;
	okay(capture(observed, 17, admitted), "record closed post-exec slots independently of Bind");
	check(admitted.slots()[0].kind == Kind::Closed && admitted.slots()[1].kind == Kind::Closed &&
		admitted.slots()[2].kind == Kind::Closed && !admitted.sameObservation(bound),
		"ordinary post-exec closed state is captured without a null device or cross-phase rewrite");
	Snapshot refused;
	check(capture(observed, 0, refused) == -EINVAL && !refused.captured(), "zero attempt preserves empty snapshot");
	process._dead = true;
	check(capture(observed, 17, refused) == -ESRCH && !refused.captured(), "dead Process cannot publish observations");
	process._dead = false;
	writer = FD();
	int readerFlags = fcntl(reader.fd(), F_GETFL);
	require(readerFlags >= 0 && fcntl(reader.fd(), F_SETFL, readerFlags | O_NONBLOCK) == 0,
		"make snapshot lifetime EOF control nonblocking");
	char byte;
	check(read(reader.fd(), &byte, 1) == 0 && !pipeLifetime.expired(),
		"observations retain inert provenance without delaying actual native pipe EOF");
	reader = FD();
	// Use the existing development completion seam to retire table entries;
	// this does not execute a guest or create a selected startup origin.
	process._lastExecAttempt = 17; process._activeExecAttempt = 17; process._execReplacementReady = true;
	okay(process.completeExecReplacement(process.eternalID(), 17), "retire observed development transport entries");
	check(process.detachDevelopmentFilesystem() == -EBUSY && !pipeLifetime.expired(),
		"attempt observations retain the exact table session after its entries retire");
	bound = {}; repeated = {}; changedFlags = {}; alias = {}; unsupported = {}; admitted = {};
	check(pipeLifetime.expired(), "retiring all phase observations releases the table's native identity pin");
	okay(process.detachDevelopmentFilesystem(), "retire standard descriptor Process table after snapshots");
	foreignSnapshot = {};
	okay(foreign.detachDevelopmentFilesystem(), "retire foreign observation table");
	okay(authority.close(), "standard descriptor authority close");
}

void execNativeNullObservations(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "exec-native-null"); fixture.file("data", "DATA"); fixture.dir("work");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "native null authority");
	std::shared_ptr<const NativeNull> resource;
	okay(NativeNullFixture::capture(resource), "capture the real fixed native null resource");
	FD alias;
	okay(resource->duplicate(alias), "duplicate retained null above standard slots");
	char byte = 'x';
	check(alias.fd() > 2 && (fcntl(alias.fd(), F_GETFD) & FD_CLOEXEC) &&
		(fcntl(alias.fd(), F_GETFL) & O_ACCMODE) == O_RDWR && read(alias.fd(), &byte, 1) == 0 &&
		byte == 'x' && write(alias.fd(), "discard", 7) == 7 && read(alias.fd(), &byte, 1) == 0,
		"retained native null duplicates read EOF and discard writes with private descriptor flags");
	auto original = resource;
	const int originalAlias = alias.fd();
	const size_t beforeRepeat = descriptors();
	check(NativeNullFixture::capture(resource) == -EBUSY && resource == original &&
		resource->duplicate(alias) == -EBUSY && alias.fd() == originalAlias && descriptors() == beforeRepeat,
		"repeated capture and occupied output preserve the existing capability and descriptors");
	FD file(openat(fixture.root.fd(), "data", O_RDWR | O_CLOEXEC));
	FD readonly(open("/dev/null", O_RDONLY | O_CLOEXEC));
	FD path(open("/dev/null", O_PATH | O_CLOEXEC));
	FD zero(open("/dev/zero", O_RDWR | O_CLOEXEC));
	FD uncloexec(dup(alias.fd()));
	require(file.fd() >= 0 && readonly.fd() >= 0 && path.fd() >= 0 && zero.fd() >= 0 && uncloexec.fd() >= 0,
		"native null invalid-source controls");
	struct stat refused{}; refused.st_ino = 73;
	check(NativeNullFixture::inspect(file.fd(), refused) == -EINVAL &&
		NativeNullFixture::inspect(readonly.fd(), refused) == -EINVAL &&
		NativeNullFixture::inspect(path.fd(), refused) == -EINVAL &&
		NativeNullFixture::inspect(zero.fd(), refused) == -EINVAL &&
		NativeNullFixture::inspect(uncloexec.fd(), refused) == -EINVAL &&
		NativeNullFixture::inspect(-1, refused) == -EBADF && refused.st_ino == 73,
		"native null validation rejects other files devices access modes and missing CLOEXEC without importing them");
	std::shared_ptr<const NativeNull> failed;
	const size_t beforeFailure = descriptors();
	failNextAllocation = true; allocationFailureObserved = false;
	int failure = NativeNullFixture::capture(failed);
	const bool allocationFailed = allocationFailureObserved; failNextAllocation = false;
	check(failure == -ENOMEM && allocationFailed && !failed && descriptors() == beforeFailure,
		"failed native null owner allocation retires its fixed-source descriptor");

	Task task;
	auto process = std::make_shared<Process>(&task.value); auto thread = process->addThread();
	okay(process->attachDevelopmentFilesystem(context(authority), 0022, 1), "single-entry native null context");
	using Snapshot = ExecStandardDescriptors;
	std::array<FD, 3> inputs;
	okay(resource->duplicate(inputs[0]), "native null observation input");
	Snapshot::Observation observed;
	okay(Snapshot::observe(inputs, {}, observed), "observe actual null metadata");
	auto capture = [&](Process& owner, const std::shared_ptr<Thread>& caller,
		const Snapshot::Observation& value, Snapshot& output) {
		std::shared_lock processLock(owner._rwlock, std::defer_lock);
		std::shared_lock threadLock(caller->_rwlock, std::defer_lock); std::lock(processLock, threadLock);
		return owner._captureExecStandardDescriptorsLocked(value, 9, output);
	};
	Snapshot unknown, bound, repeated;
	okay(capture(*process, thread, observed, unknown), "observe null without a startup resource");
	check(unknown.slots()[0].kind == Snapshot::Kind::UnsupportedNative && !unknown.slots()[0].nativeNull,
		"ordinary null possession stays an unsupported observation without the private startup grant");
	Process foreign(&task.value); auto foreignThread = foreign.addThread();
	process->captureOnlyOrigin(std::make_shared<const StartupFilesystemIdentity>());
	std::shared_ptr<const ForkCredentials> unbound;
	check(process->tryCaptureForkCredentials(unbound) == -EOPNOTSUPP && !unbound,
		"startup origin alone requires the registered caller even without a cwd override");
	process->captureOnlyOrigin({});
	okay(process->developmentFilesystemChdir(thread, "/work", true), "override the exact caller cwd before capture");
	auto exerciseCapture = [&](const char* description) {
		std::shared_ptr<const ForkCredentials> saved;
		check(process->tryCaptureForkCredentials(saved) == -EOPNOTSUPP && !saved,
			"selected snapshot requires an explicit caller");
		check(process->tryCaptureForkCredentials(saved, foreignThread) == -ESRCH && !saved,
			"a different Process's matching numeric Thread identity cannot capture");
		check(process->tryCaptureForkCredentials(saved, thread) == 0 && saved &&
			process->matchesCapturedContext(saved->filesystem, thread), description);
		if (!saved) return;
		Task childTask;
		auto child = std::make_shared<Process>(&childTask.value);
		child->identity = 8; child->nativeID = 1902;
		FD writer;
		auto reservation = ForkReservation::create(saved, writer);
		auto consumed = reservation->consume(writer.fd(), child->id(), false, child);
		std::vector<DevelopmentHandle> inherited;
		const auto before = child->_groups;
		// Exercise the pre-initialization seam on the exact reservation owner.
		child->_dtapeTask = nullptr;
		child->_forkCheckinState = Process::ForkCheckinState::Pending;
		Process::PendingRegistration pending{child, true, process->nsid()};
		std::unique_ptr<const Process::PreparedForkChannels> channels;
		auto prepare = [&](int initial, int replacement) {
			return child->_prepareForkChannels(pending, consumed.completion,
				FD(dup(initial)), FD(dup(replacement)), channels);
		};
		int peer[3][2];
		for (auto& pair : peer)
			require(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0, "private fork channel pair");
		const struct ucred supervisor{getpid(), getuid(), getgid()};
		check(prepare(peer[1][0], peer[2][0]) == -EOPNOTSUPP && !channels,
			"missing trusted parent channel or startup identity refuses preparation");
		process->_replacementImageMemoryCapture = RetainedImageMemoryFixture::forkParentChannel(
			*process, FD(dup(peer[0][0])), supervisor);
		if (process->_hasSelectedStartupFilesystemLocked()) {
			uint64_t staged = 0;
			const int aliasCode = process->_prepareSelectedForkChannels(11, peer[1][0], peer[1][0], reservation, staged);
			check((aliasCode == -EINVAL || aliasCode == -EOPNOTSUPP) && !staged,
				"selected stage refuses an aliased channel pair");
			check(process->_prepareSelectedForkChannels(11, writer.fd(), peer[2][0], reservation, staged) == -ENOTSOCK,
				"selected stage refuses a non-socket endpoint");
			const int stagedCode = process->_prepareSelectedForkChannels(11, peer[1][0], peer[2][0], reservation, staged);
			check(stagedCode == 0, "selected stage accepts a fresh supervisor-authored pair");
			if (!stagedCode) {
				check(staged && process->_selectedForkChannels.size() == 1 &&
					process->_selectedForkChannels.at(staged).parentLifetime == process->_pidfd,
					"selected stage retains exact parent lifetime and private copies");
				check(process->_cancelSelectedForkChannels(12, staged) == -ESRCH &&
					process->_selectedForkChannels.size() == 1,
					"foreign issuer cannot retire a staged operation");
				check(process->_cancelSelectedForkChannels(11, staged) == 0 &&
					process->_selectedForkChannels.empty() &&
					process->_cancelSelectedForkChannels(11, staged) == -ESRCH,
					"issuer cancellation retires exactly one staged operation");
				uint64_t retired = 0;
				check(process->_prepareSelectedForkChannels(11, peer[1][0], peer[2][0], reservation, retired) == 0,
					"issuer can stage a fresh operation after cancellation");
				process->_retireSelectedForkChannels(12);
				check(process->_selectedForkChannels.size() == 1,
					"unrelated thread retirement leaves staged owner intact");
				process->_retireSelectedForkChannels(11);
				check(process->_selectedForkChannels.empty() &&
					process->_cancelSelectedForkChannels(11, retired) == -ESRCH,
					"caller thread retirement revokes its staged channel pair");
			}
			++process->identity;
			check(prepare(peer[1][0], peer[2][0]) == -ESTALE && !channels,
				"same native PID under a different parent registration is stale");
			--process->identity;
			pending._initializationAttempted = true;
			check(prepare(peer[1][0], peer[2][0]) == -EINVAL && !channels,
				"channel preparation cannot run after registration initialization");
			pending._initializationAttempted = false;
			check(prepare(peer[1][0], peer[1][0]) == -EINVAL && !channels &&
				prepare(peer[0][0], peer[2][0]) == -EINVAL && !channels &&
				prepare(peer[1][0], peer[0][0]) == -EINVAL && !channels,
				"reject aliases between both child channels and the retained parent channel");
			check(prepare(writer.fd(), peer[2][0]) == -ENOTSOCK && !channels,
				"a reservation descriptor is not a supervisor channel");
			process->_replacementImageMemoryCapture = RetainedImageMemoryFixture::forkParentChannel(
				*process, FD(dup(peer[0][0])), {getpid() + 1, getuid(), getgid()});
			check(prepare(peer[1][0], peer[2][0]) == -EPERM && !channels,
				"mismatched peer credentials cannot prepare a child channel");
			process->_replacementImageMemoryCapture = RetainedImageMemoryFixture::forkParentChannel(
				*process, FD(dup(peer[0][0])), supervisor);
			const int code = prepare(peer[1][0], peer[2][0]);
			if (code == -EOPNOTSUPP) {
				check(!channels, "unsupported native memory policy keeps child resources empty");
			} else {
				check(!code && channels && channels->snapshot == saved && channels->child.lock() == child &&
					channels->lifetime == child->_pidfd && channels->initial && channels->replacement &&
					channels->replacement != process->_replacementImageMemoryCapture &&
					prepare(peer[1][0], peer[2][0]) == -EBUSY,
					"distinct supervisor channels are prepared once and remain unpublished");
			}
			for (const auto& [observe, dispose] : {std::pair{false, false}, std::pair{true, false}, std::pair{true, true}}) {
				channels.reset();
				process->_replacementImageMemoryCapture = RetainedImageMemoryFixture::forkParentChannel(
					*process, FD(dup(peer[0][0])), supervisor, observe, dispose);
				modelForkCommandLine = true;
				const int result = prepare(peer[1][0], peer[2][0]);
				modelForkCommandLine = false;
				check(!result && channels && channels->replacement &&
					channels->replacement != process->_replacementImageMemoryCapture &&
					channels->replacement->standardObservationEnabled() == observe &&
					channels->replacement->standardDispositionEnabled() == dispose,
					!observe ? "child descriptor protocol stays disabled by default" :
					!dispose ? "child inherits observation without disposition" :
					"child inherits both supervisor descriptor options on a fresh channel");
			}
		} else {
			check(prepare(peer[1][0], peer[2][0]) == -EOPNOTSUPP && !channels,
				"a startup null alone cannot select a child origin");
		}
		const auto phase = reservation->completionStatus(process);
		check(phase && phase->phase == ForkReservation::Phase::Installing &&
			!child->_imageMemory && !child->_replacementImageMemoryCapture && !child->_developmentFilesystem,
			"resource preparation neither spends the reservation nor attaches child state");
		channels.reset();
		process->_replacementImageMemoryCapture.reset();
		for (auto& pair : peer) { close(pair[0]); close(pair[1]); }
		child->_dtapeTask = &childTask.value;
		check(consumed.result == ForkReservation::ConsumeResult::Success &&
			child->installDevelopmentForkFilesystem(consumed.completion, inherited) == -EOPNOTSUPP &&
			inherited.empty() && !child->_developmentFilesystem && child->_groups == before,
			"unbound installation leaves the child and its output untouched");
		auto status = reservation->completionStatus(process);
		check(status && status->phase == ForkReservation::Phase::Failed && status->error == -EOPNOTSUPP &&
			consumed.completion.installed() == -EALREADY, "refused installation is terminal");
	};
	process->captureOnlyOrigin(std::make_shared<const StartupFilesystemIdentity>());
	exerciseCapture("retain only the selected origin and exact caller cwd without Thread entries");
	process->captureOnlyOrigin({});
	process->retirementOnlyNativeNull(resource);
	exerciseCapture("retain the exact startup null and caller cwd without Thread entries");
	okay(process->developmentFilesystemClearThreadDirectory(thread), "clear capture fixture override");
	okay(capture(*process, thread, observed, bound), "observe null with retained startup resource");
	okay(capture(*process, thread, observed, repeated), "repeat native null observation");
	check(bound.slots()[0].kind == Snapshot::Kind::NativeNull && bound.slots()[0].nativeNull == resource &&
		bound.slots()[0].access == (NativePipe::readAccess | NativePipe::writeAccess) &&
		bound.slots()[0].serial == 0 && bound.sameObservation(repeated),
		"native null observation joins the singleton resource without issuing a table handle");
	DevelopmentHandle handle, extra;
	okay(process->developmentFilesystemOpen(thread, "/data", DataAccess::Read, false, handle), "retain ordinary grant beside null resource");
	check(handle.serial == 1 && process->developmentFilesystemOpen(thread, "/data", DataAccess::Read, false, extra) == -EMFILE,
		"unissued null capability preserves the configured ordinary handle capacity and serials");
	std::shared_ptr<const ProcessState> forkState;
	{
		std::shared_lock lock(process->_rwlock);
		check(process->_captureDevelopmentFilesystemForForkLocked(forkState) == -EOPNOTSUPP && !forkState,
			"dormant fork snapshot cannot propagate the startup null resource");
	}
	std::shared_ptr<const ForkCredentials> protectedCapture;
	const auto referencesBeforeCredentialCapture = resource.use_count();
	check(process->tryCaptureForkCredentials(protectedCapture, thread) == 0 && protectedCapture &&
		protectedCapture->filesystem && resource.use_count() > referencesBeforeCredentialCapture,
		"registered caller captures the same startup resource for a later authenticated install");
	okay(foreign.attachDevelopmentFilesystem(context(authority), 0022), "foreign null observation context");
	Snapshot foreignSnapshot;
	okay(capture(foreign, foreignThread, observed, foreignSnapshot), "observe same null node in foreign session");
	check(foreignSnapshot.slots()[0].kind == Snapshot::Kind::UnsupportedNative &&
		!bound.sameObservation(foreignSnapshot), "null node identity does not import another session's grant");
	process->_lastExecAttempt = 9; process->_activeExecAttempt = 9; process->_execReplacementReady = true;
	okay(process->completeExecReplacement(process->eternalID(), 9), "ordinary development completion with null resource");
	process->_execImageSequence = 9;
	Snapshot admitted;
	okay(capture(*process, thread, observed, admitted), "observe retained null after ordinary completion");
	check(admitted.slots()[0].nativeNull == resource && !bound.sameObservation(admitted) &&
		readHandle(*process, thread, handle) == "DATA" && read(alias.fd(), &byte, 1) == 0,
		"ordinary completion preserves null ownership existing grants and descriptor behavior");
	closeHandle(*process, thread, handle);
	std::weak_ptr<const NativeNull> lifetime = resource;
	resource.reset();
	original.reset();
	inputs = {};
	foreignSnapshot = {};
	okay(foreign.detachDevelopmentFilesystem(), "foreign native null context detach");
	process.reset();
	check(!lifetime.expired(), "phase observations retain the null resource after Process retirement");
	unknown = {}; bound = {}; repeated = {}; admitted = {};
	drainPreparedCleanup();
	check(!forkState && protectedCapture && !lifetime.expired(),
		"the caller snapshot retains the resource after dropping the parent and observations");
	protectedCapture.reset();
	drainPreparedCleanup();
	check(lifetime.expired() && read(alias.fd(), &byte, 1) == 0,
		"final session retirement releases the null owner while an issued alias retains its own native lifetime");
	okay(authority.close(), "native null authority close");
}

void readonlyPreparedPublication(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "readonly-prepared-publication"); fixture.file("data", "0123456789");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "prepared publication authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "prepared publication development context");
	DevelopmentHandle handle;
	okay(process.developmentFilesystemOpen(thread, "/data", DataAccess::Read, false, handle), "prepared publication grant");
	uint64_t initial = 0;
	okay(process.developmentFilesystemSeek(thread, handle, 2, SeekOrigin::Begin, initial), "prepared initial cursor");
	for (int action : {0, 1, 2}) {
		for (int revocation : {0, 1, 2}) {
			std::vector<uint8_t> output{0x5a}; uint64_t offset = 73;
			int error = process.stagedReadonlyRefusal(thread, handle, action, [&] {
				if (revocation == 0) { std::unique_lock lock(process._rwlock); ++process._lastExecAttempt; }
				if (revocation == 1) { std::unique_lock lock(thread->_rwlock); thread->_dead = true; }
				if (revocation == 2) { std::unique_lock lock(process._rwlock); process._dead = true; }
			}, output, offset);
			if (revocation == 1) { std::unique_lock lock(thread->_rwlock); thread->_dead = false; }
			if (revocation == 2) { std::unique_lock lock(process._rwlock); process._dead = false; }
			OpenDescriptionStatus description;
			okay(process.developmentFilesystemDescriptionStatus(thread, handle, description), "inspect refused prepared description");
			check(error == (revocation == 0 ? -ESTALE : -ESRCH) && output == std::vector<uint8_t>{0x5a} &&
				offset == 73 && description.offset == 2 && description.flags == DescriptionFlags::None,
				"staged read seek and flags preserve shared state and outputs after epoch Thread or Process revocation");
		}
	}
	closeHandle(process, thread, handle);
}

void readonlyLeaseEntryRetirement(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "readonly-entry-retirement"); fixture.file("data", "DATA");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "retirement authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022, 1), "single-entry retirement context");
	DevelopmentHandle handle;
	okay(process.developmentFilesystemOpen(thread, "/data", DataAccess::Read, false, handle), "ordinary retirement grant");
	FD writer = process.retirementOnlyLease(handle);
	FD alias(dup(writer.fd())); require(alias.fd() >= 0, "retirement writer duplicate");
	std::vector<uint8_t> bytes{0x5a};
	check(process.readonlyFilesystemReadAt(thread, writer.fd(), 0, 4, bytes) == -EOPNOTSUPP &&
		process.developmentFilesystemRead(thread, handle, 0, 4, bytes) == -EBADF,
		"retirement-only pipe creates neither startup authority nor a development-handle alias");
	writer = FD{};
	process.dispatchRetirementOnlyHangup();
	DevelopmentHandle replacement{9, 8, 7};
	check(process.developmentFilesystemOpen(thread, "/data", DataAccess::Read, false, replacement) == -EMFILE,
		"a surviving writer keeps the single Process lease entry occupied");
	alias = FD{};
	process.dispatchRetirementOnlyHangup();
	check(process.developmentFilesystemOpen(thread, "/data", DataAccess::Read, false, replacement) == 0 &&
		replacement.serial > handle.serial,
		"actual hangup retirement releases the bounded entry without reusing its serial");
	FD retainedWriter = process.retirementOnlyLease(replacement);
	check(!process.closeOnExec(replacement), "retirement control retains a deliberately non-CLOEXEC entry");
	process._lastExecAttempt = 1; process._activeExecAttempt = 1; process._execReplacementReady = true;
	check(process.completeExecReplacement(process.eternalID(), 1) == 0,
		"actual exact exec completion retires the transport entry independently of descriptor flags");
	struct pollfd event{retainedWriter.fd(), POLLERR, 0};
	check(poll(&event, 1, 0) == 1 && (event.revents & POLLERR),
		"completed image retirement closes the reader despite a retained foreign writer");
	okay(process.detachDevelopmentFilesystem(), "retirement context detach");
	okay(authority.close(), "retirement authority close");
}

void nativePipePublicationAndRetirement(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "native-pipe-publication"); fixture.file("data", "DATA");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "native pipe authority");
	Task task;
	FD reader(open("/dev/null", O_RDONLY | O_CLOEXEC)), writer(open("/dev/null", O_WRONLY | O_CLOEXEC));
	require(reader.fd() >= 0 && writer.fd() >= 0, "native pipe output sentinels");
	const int oldReader = reader.fd(), oldWriter = writer.fd();
	{
		Process process(&task.value); auto thread = process.addThread();
		check(process.createNativePipe(thread, reader, writer) == -ENXIO && reader.fd() == oldReader && writer.fd() == oldWriter,
			"native pipe creation requires a selected attachment and preserves both endpoint outputs");
		check(process.createNativePipe(thread, reader, reader) == -EINVAL && reader.fd() == oldReader,
			"Process pipe creation rejects overlapping ownership destinations");
		okay(process.attachDevelopmentFilesystem(context(authority), 0022, 1), "native pipe refusal context");
		check(process.createNativePipe(thread, reader, writer) == -EOPNOTSUPP && reader.fd() == oldReader && writer.fd() == oldWriter,
			"development attachment alone cannot activate server-created ordinary pipe routing");
		check(process.createNativePipe({}, reader, writer) == -ESRCH,
			"native pipe creation requires its exact live Thread");
		process._pendingExecAttempts.emplace(1, nullptr);
		check(process.createNativePipe(thread, reader, writer) == -EBUSY,
			"a pending image replacement prevents new ordinary pipe publication");
		process._pendingExecAttempts.clear(); process.lifetimeWriter.reset();
		check(process.createNativePipe(thread, reader, writer) == -ESRCH,
			"native Process lifetime termination prevents pipe creation before registry cleanup");
	}
	for (int scenario = 0; scenario < 4; ++scenario) {
		Process process(&task.value); auto thread = process.addThread();
		okay(process.attachDevelopmentFilesystem(context(authority), 0022, 1), "native pipe staged refusal context");
		const size_t before = descriptors();
		int result = process.stagedNativePipeRefusal(thread, [&] {
			if (scenario == 1) { std::unique_lock lock(process._rwlock); ++process._lastExecAttempt; }
			if (scenario == 2) { std::unique_lock lock(thread->_rwlock); thread->_dead = true; }
			if (scenario == 3) { std::unique_lock lock(process._rwlock); process._dead = true; }
		}, reader, writer);
		check(result == (scenario == 0 ? -EOPNOTSUPP : scenario == 1 ? -ESTALE : -ESRCH) &&
			reader.fd() == oldReader && writer.fd() == oldWriter && descriptors() == before,
			"a final publication refusal retires both prepared endpoints and pin while preserving both caller owners");
		okay(process.detachDevelopmentFilesystem(), "a failed pipe publication releases its reserved slot and session reference");
	}
	{
		Process process(&task.value); auto thread = process.addThread();
		okay(process.attachDevelopmentFilesystem(context(authority), 0022, 1), "native pipe retirement context");
		DevelopmentHandle handle;
		okay(process.developmentFilesystemOpen(thread, "/data", DataAccess::Read, false, handle), "native pipe retirement reservation");
		FD endpointReader, endpointWriter;
		auto provenance = process.retirementOnlyNativePipe(handle, endpointReader, endpointWriter);
		ReadonlyDescriptorDisposition route = ReadonlyDescriptorDisposition::Managed;
		check(process.readonlyFilesystemClassify(thread, endpointReader.fd(), route) == -EOPNOTSUPP &&
			process.readonlyFilesystemClassify(thread, endpointWriter.fd(), route) == -EOPNOTSUPP &&
			route == ReadonlyDescriptorDisposition::Managed,
			"a retirement-only positive origin cannot manufacture selected startup admission");
		check(process.developmentFilesystemClose(thread, handle) == -EBADF &&
			process.developmentFilesystemSetCloseOnExec(thread, handle, true) == -EBADF,
			"native provenance is neither a guessed development handle nor a mutable descriptor-table flag");
		std::shared_ptr<const ProcessState> inherited;
		int inheritance;
		{ std::unique_lock lock(process._rwlock); inheritance = process._captureDevelopmentFilesystemForForkLocked(inherited); }
		check(inheritance == 0 && inherited && !process._hasSelectedStartupFilesystemLocked(),
			"development fork snapshot retains exact native pipe provenance without selected startup authority");
		Process foreign(&task.value); auto foreignThread = foreign.addThread();
		check(foreign.readonlyFilesystemClassify(foreignThread, endpointReader.fd(), route) == -EBADF &&
			foreign.readonlyFilesystemClassify(foreignThread, endpointWriter.fd(), route) == -EBADF,
			"native endpoint possession does not import another Process's positive provenance");
		FD alias(dup(endpointWriter.fd())); require(alias.fd() >= 0, "native provenance retirement alias");
		endpointWriter = FD{};
		DevelopmentHandle replacement{9, 8, 7};
		check(process.developmentFilesystemOpen(thread, "/data", DataAccess::Read, false, replacement) == -EMFILE,
			"a native pipe consumes one of the existing bounded Process slots");
		alias = FD{}; char byte;
		check(read(endpointReader.fd(), &byte, 1) == 0 && !provenance.expired(),
			"ordinary EOF does not imply or trigger provenance retirement");
		endpointReader = FD{};
		check(process.developmentFilesystemOpen(thread, "/data", DataAccess::Read, false, replacement) == -EMFILE &&
			!provenance.expired(), "final endpoint close retains the explicitly bounded identity slot");
		check(!process.closeOnExec(handle), "retirement control deliberately leaves its entry close-on-exec flag clear");
		process._lastExecAttempt = 1; process._activeExecAttempt = 1; process._execReplacementReady = true;
		check(process.completeExecReplacement(process.eternalID(), 1) == 0 && !provenance.expired(),
			"exact image retirement releases its table while the prepared child snapshot retains native provenance");
		inherited.reset();
		check(provenance.expired(), "retiring the final unused fork snapshot releases its native identity pin");
		check(process.developmentFilesystemOpen(thread, "/data", DataAccess::Read, false, replacement) == 0 &&
			replacement.serial > handle.serial, "retired native provenance frees capacity without reusing its serial");
		closeHandle(process, thread, replacement); okay(process.detachDevelopmentFilesystem(), "retire native pipe context");
	}
	std::weak_ptr<NativePipe> retired;
	FD remainingReader, remainingWriter;
	{
		Process process(&task.value); auto thread = process.addThread();
		okay(process.attachDevelopmentFilesystem(context(authority), 0022, 1), "native pipe Process lifetime context");
		DevelopmentHandle handle;
		okay(process.developmentFilesystemOpen(thread, "/data", DataAccess::Read, false, handle), "native pipe Process lifetime reservation");
		retired = process.retirementOnlyNativePipe(handle, remainingReader, remainingWriter);
		process._dead = true;
		ReadonlyDescriptorDisposition route = ReadonlyDescriptorDisposition::Managed;
		check(process.readonlyFilesystemClassify(thread, remainingReader.fd(), route) == -ESRCH &&
			route == ReadonlyDescriptorDisposition::Managed, "Process death withdraws ordinary pipe routing before table disposal");
	}
	check(retired.expired() && write(remainingWriter.fd(), "x", 1) == 1,
		"Process disposal releases its identity pin without owning the surviving endpoint references");
	char byte;
	check(read(remainingReader.fd(), &byte, 1) == 1 && byte == 'x', "native pipe I/O survives provenance owner retirement");
}

void ordinary(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "process-ordinary"); fixture.dir("work");
	fixture.file("work/data", "DATA", metadata(Kind::Regular, 101, 201, 06755));
	fixture.file("top", "TOP"); fixture.dir("denied", metadata(Kind::Directory, 500, 600, 0700));
	fixture.dir("work/nested"); fixture.file("work/nested/value", "NESTED");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "ordinary authority");
	Task task; Process process(&task.value); auto thread = process.addThread(), other = process.addThread(2, 12);
	process._groups = {202, 203};
	DevelopmentHandle handle{999, 888, 777}, prior = handle;
	check(process.developmentFilesystemOpen(thread, "top", DataAccess::Read, false, handle) == -ENXIO && same(handle, prior),
		"ordinary Process has no managed attachment and preserves output");
	darling_recorded_path_stat unattached{}; unattached.kind = 93;
	check(process.developmentFilesystemPathStat(thread, "/top", PathFinalSymlink::Follow, unattached) == -ENXIO &&
		unattached.kind == 93, "ordinary Process refuses projected path metadata without an attachment");
	check(process.attachDevelopmentFilesystem(context(authority), 0022) == 0,
		"explicit caller-owned context attaches without consulting native identity");
	check(process.attachDevelopmentFilesystem(context(authority), 0077) == -EBUSY,
		"an existing attachment is not silently replaced");
	check(process.developmentFilesystemChdir(thread, "work") == 0,
		"process cwd uses the actual retained directory and search rules");
	check(process.developmentFilesystemOpen(other, "data", DataAccess::ReadWrite, true, handle) == 0 && readHandle(process, thread, handle) == "DATA",
		"another registered thread observes shared process cwd and actual bytes");
	RecordedStatus before{}; okay(process.developmentFilesystemStatus(thread, handle, before), "before status");
	check(before.metadata.uid == 101 && before.metadata.gid == 201 && before.metadata.mode == 06755 &&
		nativeStat(fixture.root.fd(), "work/data").st_uid == getuid() && (nativeStat(fixture.root.fd(), "work/data").st_mode & 07777) == 0600,
		"authored guest metadata stays distinct from ordinary native owner and mode");
	check(process.developmentFilesystemWrite(thread, handle, 1, bytes("xy")) == 0 && readHandle(process, other, handle) == "DxyA",
		"explicit-offset write changes real data through the existing authority");
	okay(process.developmentFilesystemSyncFile(other, handle), "sync through shared process handle");
	RecordedStatus after{}; okay(process.developmentFilesystemStatus(thread, handle, after), "after status");
	check(after.metadata.contentRevision == before.metadata.contentRevision + 1 && after.metadata.mode == 0755,
		"nonroot data mutation uses shared revision and set-ID clearing");
	DevelopmentHandle duplicate;
	check(process.closeOnExec(handle) && process.developmentFilesystemDuplicate(thread, handle, duplicate) == 0 &&
		!process.closeOnExec(duplicate) && !same(handle, duplicate), "duplicate retains grant with a distinct handle and clear descriptor flag");
	ProcessOperation captured;
	okay(process._selectDevelopmentFilesystem(thread, &handle, captured), "select retained in-flight operation");
	check(process.detachDevelopmentFilesystem() == -EBUSY, "in-flight selection prevents attachment retirement");
	closeHandle(process, thread, handle);
	check(process.developmentFilesystemSyncFile(thread, handle) == -EBADF &&
		process.developmentFilesystemSyncFile(thread, duplicate) == 0, "only the live duplicate can still sync");
	std::vector<uint8_t> content = bytes("sentinel");
	check(process.developmentFilesystemRead(thread, handle, 0, 10, content) == -EBADF && content == bytes("sentinel"),
		"fresh lookup of a closed handle fails without changing output");
	check(process.capturedRead(captured, content) == 0 && content == bytes("DxyA") && readHandle(process, thread, duplicate) == "DxyA",
		"closing one entry preserves captured operation and duplicated grant");
	captured = {}; closeHandle(process, thread, duplicate);
	check(process.developmentFilesystemChdir(thread, "/denied") == -EACCES &&
		process.developmentFilesystemChdir(thread, "/top") == -ENOTDIR,
		"failed chdir preserves previous cwd for denied and nondirectory targets");
	check(process.developmentFilesystemOpen(thread, "data", DataAccess::Read, false, handle) == 0,
		"prior cwd remains usable after refusals"); closeHandle(process, thread, handle);
	DevelopmentHandle directory;
	okay(process.developmentFilesystemOpenDirectory(thread, "/work", false, directory), "retain directory table entry");
	check(process.developmentFilesystemOpen(thread, "data", DataAccess::Read, false, handle, &directory) == 0,
		"relative managed dirfd selects its retained directory"); closeHandle(process, thread, handle);
	DevelopmentHandle invalid{};
	check(process.developmentFilesystemOpen(thread, "/top", DataAccess::Read, false, handle, &invalid) == 0,
		"absolute open ignores an invalid relative handle");
	check(process.developmentFilesystemOpen(thread, "value", DataAccess::Read, false, prior, &handle) == -ENOTDIR &&
		process.developmentFilesystemOpen(thread, "data", DataAccess::Read, false, prior, &invalid) == -EBADF,
		"relative selection rejects wrong-kind and unknown managed handles"); closeHandle(process, thread, handle);
	check(process.developmentFilesystemChdir(thread, "/work", false, &invalid) == 0 &&
		process.developmentFilesystemCreate(thread, "/absolute-created", 0600, DataAccess::ReadWrite, false, handle, &invalid) == 0,
		"absolute chdir and create also ignore invalid relative handles"); closeHandle(process, thread, handle);
	PathContext root = context(authority); auto owner = credentials();
	okay(PathResolver(root).rename("work", nullptr, "moved", nullptr, owner), "rename retained working directory");
	check(process.developmentFilesystemOpen(thread, "data", DataAccess::Read, false, handle) == 0,
		"process cwd follows its object through managed rename"); closeHandle(process, thread, handle);
	check(process.developmentFilesystemOpen(thread, "data", DataAccess::Read, false, handle, &directory) == 0,
		"managed directory handle also survives rename"); closeHandle(process, thread, handle); closeHandle(process, thread, directory);
	check(process.developmentFilesystemChdir(thread, "nested", true) == 0 &&
		process.developmentFilesystemOpen(thread, "value", DataAccess::Read, false, handle) == 0 && readHandle(process, thread, handle) == "NESTED",
		"explicit registered-thread cwd override selects its own retained object"); closeHandle(process, thread, handle);
	check(process.developmentFilesystemOpen(other, "data", DataAccess::Read, false, handle) == 0,
		"thread override leaves process cwd for other threads intact"); closeHandle(process, thread, handle);
	check(process.developmentFilesystemClearThreadDirectory(other) == -EBADF,
		"another thread cannot clear the calling thread's override");
	okay(process.developmentFilesystemClearThreadDirectory(thread), "clear override");
	check(process.developmentFilesystemClearThreadDirectory(thread) == -EBADF,
		"reset without a thread directory reports EBADF");
	check(process.developmentFilesystemOpen(thread, "data", DataAccess::Read, false, handle) == 0,
		"clearing an override resumes process cwd"); closeHandle(process, thread, handle);
	uint16_t previous = 999;
	check(process.developmentFilesystemUmask(thread, 0177, previous) == 0 && previous == 0022,
		"guest mask changes process state and reports prior mask");
	check(process.developmentFilesystemCreate(thread, "created", 0666, DataAccess::ReadWrite, false, handle) == 0,
		"exclusive creation consumes current task credentials and process mask");
	okay(process.developmentFilesystemStatus(thread, handle, after), "created status");
	check(after.metadata.uid == 101 && after.metadata.gid == 201 && after.metadata.mode == 0600,
		"creation uses explicit guest UID, parent GID and masked permissions");
	prior = handle;
	check(process.developmentFilesystemCreate(thread, "created", 0600, DataAccess::Read, false, handle) == -EEXIST && same(prior, handle),
		"exclusive duplicate-name refusal preserves the prior handle"); closeHandle(process, thread, handle);
	check(process.developmentFilesystemUmask(thread, 07777, previous) == 0 && previous == 0177 &&
		process.developmentFilesystemUmask(thread, 0022, previous) == 0 && previous == 0777,
		"only nine permission bits belong to the guest creation mask");
	root = {};
	check(authority.close() == -EBUSY, "attached retained context prevents authority close");
	okay(process.detachDevelopmentFilesystem(), "detach empty table");
	okay(authority.close(), "close after all managed owners retire");
	check(task.value.references == 1 && task.value.notifications == 0,
		"filesystem snapshots release task ownership without credential publication");
}

void writableObservation(const std::string& base, ComponentVolume config) {
	Fixture f(base, "writable-stat");
	auto data = metadata(Kind::Regular, 0, 0, 0666);
	f.file("source", "original", data);
	f.alias("source", "alias", data);
	f.dir("home", metadata(Kind::Directory, 60010, 60020, 0700));
	config.writableFileNumbers = true;
	config.writableReporting = GuestReportingSelection{INT32_MAX, {GuestStatSource::BackingObservation, 0, 0}};
	WritableObjectPins pins;
	for (const auto& seed : f.seed)
		pins.emplace(seed.path, retainObject(f.root.fd(), seed.path.empty() ? "." : seed.path.c_str()));
	FilesystemAuthority authority;
	okay(FilesystemAuthority::seedDevelopment(f.root.fd(), f.stage.fd(), f.store.fd(), config, f.seed, {}, authority, &pins),
		"seed numbered writable process fixture");
	Task task;
	Process process(&task.value);
	auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "attach private process fixture");
	DevelopmentHandle root, file;
	okay(process.developmentFilesystemOpenDirectory(thread, "/", false, root), "open private root");
	okay(process.developmentFilesystemOpen(thread, "source", DataAccess::ReadWrite, false, file, &root), "open source");
	darling_recorded_path_stat before{}, held{}, named{};
	okay(process.developmentFilesystemPathStat(thread, "alias", PathFinalSymlink::Reject, before, &root), "stat original alias");
	okay(process.developmentFilesystemWrite(thread, file, 0, bytes("replacement")), "extend held file");
	okay(process.developmentFilesystemSyncFile(thread, file), "sync extended file");
	okay(process.developmentFilesystemRename(thread, "alias", &root, "renamed", &root), "rename writable alias");
	okay(process.developmentFilesystemStat(thread, file, held), "stat retained process file");
	okay(process.developmentFilesystemPathStat(thread, "/renamed", PathFinalSymlink::Follow, named), "stat renamed file");
	check(before.fields.size == 8 && held.fields.size == 11 && named.fields.size == 11 &&
		before.fields.inode && before.fields.inode == held.fields.inode && held.fields.inode == named.fields.inode &&
		held.fields.device == INT32_MAX && named.fields.device == held.fields.device &&
		held.fields.uid == 0 && held.fields.gid == 0 && named.fields.uid == 0 && named.fields.gid == 0 &&
		held.fields.permissions == 0666 && named.fields.permissions == 0666 && held.fields.links == 2 && named.fields.links == 2,
		"held and renamed process files report the same recorded owner, mode, identity and current size");
	if (config.handleProfile == NativeHandleProfile::IdentityOnly) {
		FD native(openat(f.root.fd(), "renamed", O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
		Object linked;
		okay(Object::pin(native.fd(), linked), "retain the independently opened native alias");
		RecordedStatus result{};
		okay(authority.statusHeldFile(NativeWorkContext(), linked, result).error, "report on the held registered file");
		darling_recorded_path_stat projected{};
		okay(developmentWritablePathStat(result, projected), "project the held native observation");
		check(projected.fields.uid == held.fields.uid && projected.fields.gid == held.fields.gid &&
			projected.fields.permissions == held.fields.permissions && projected.fields.size == held.fields.size &&
			projected.fields.inode == held.fields.inode && projected.fields.device == held.fields.device &&
			projected.fields.links == held.fields.links, "native alias reports the same recorded identity and metadata");

		FD unknown(openat(f.hidden.fd(), "unknown", O_CREAT | O_EXCL | O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0600));
		FD foreign(open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC));
		Object unregistered, foreignMount;
		okay(Object::pin(unknown.fd(), unregistered), "retain same-mount file outside the records");
		okay(Object::pin(foreign.fd(), foreignMount), "retain a file on another mount");
		result.nativeSize = 999;
		check(authority.statusHeldFile(NativeWorkContext(), unregistered, result).error == -ENOENT &&
			authority.statusHeldFile(NativeWorkContext(), foreignMount, result).error == -EXDEV &&
			authority.statusHeldFile(NativeWorkContext(), *pins.at(""), result).error == -EOPNOTSUPP &&
			result.nativeSize == 999, "unregistered, foreign and non-file descriptors preserve output");
		require(linkat(f.root.fd(), "source", f.hidden.fd(), "unlisted-alias", 0) == 0, "introduce unrecorded native link");
		check(authority.statusHeldFile(NativeWorkContext(), linked, result).error == -ESTALE && result.nativeSize == 999,
			"unexpected native link count refuses held status");
		require(unlinkat(f.hidden.fd(), "unlisted-alias", 0) == 0, "retire unrecorded native link");
		okay(authority.statusHeldFile(NativeWorkContext(), linked, result).error, "an unrelated descriptor does not poison the authority");

		RecordedStatus directoryResult{};
		okay(authority.statusHeldDirectory(NativeWorkContext(), *pins.at("home"), directoryResult).error,
			"report on a held registered home directory");
		darling_recorded_path_stat directoryByName{}, directoryByFd{};
		okay(process.developmentFilesystemPathStat(thread, "home", PathFinalSymlink::Reject, directoryByName, &root),
			"report the same registered home by name");
		okay(developmentWritablePathStat(directoryResult, directoryByFd), "project the held directory observation");
		check(directoryByFd.kind == DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY &&
			directoryByFd.fields.uid == 60010 && directoryByFd.fields.gid == 60020 &&
			directoryByFd.fields.permissions == 0700 && directoryByFd.fields.links == directoryByName.fields.links &&
			directoryByFd.fields.inode == directoryByName.fields.inode &&
			directoryByFd.fields.device == directoryByName.fields.device,
			"held and named directory status share guest ownership and identity");
		auto nativeDirectory = retainObject(f.hidden.fd(), ".");
		directoryResult.nativeSize = 999;
		check(authority.statusHeldDirectory(NativeWorkContext(), *nativeDirectory, directoryResult).error == -ENOENT &&
			authority.statusHeldDirectory(NativeWorkContext(), linked, directoryResult).error == -EOPNOTSUPP &&
			authority.statusHeldDirectory(NativeWorkContext(), foreignMount, directoryResult).error == -EXDEV &&
			directoryResult.nativeSize == 999, "unregistered, foreign and non-directory objects preserve output");
	}
	named.fields.size = 999;
	check(process.developmentFilesystemPathStat(thread, "alias", PathFinalSymlink::Follow, named, &root) == -ENOENT &&
		named.fields.size == 999, "missing alias preserves output");
	{
		ProcessOperation operation;
		RecordedStatus record{};
		okay(process._developmentStatus(thread, &file, nullptr, PathFinalSymlink::Reject, operation, record), "capture prior status");
		++process._lastExecAttempt;
		check(process._projectDevelopmentStatus(operation, record, named) == -ESTALE && named.fields.size == 999,
			"prior process epoch cannot publish an observation");
	}
	closeHandle(process, thread, file);
	check(process.developmentFilesystemStat(thread, file, named) == -EBADF && named.fields.size == 999,
		"closed handle cannot publish an observation");
	closeHandle(process, thread, root);
	okay(process.detachDevelopmentFilesystem(), "detach observation fixture");
	okay(authority.close(), "close observation fixture");

	// Reacquire pins after the rename. A new process with different IDs
	// must see the checkpoint's owners through both stat routes.
	pins.clear();
	for (auto& item : f.seed) {
		if (item.path == "alias") item.path = "renamed";
		if (item.metadata.kind == Kind::Regular) ++item.metadata.contentRevision;
		pins.emplace(item.path, retainObject(f.root.fd(), item.path.empty() ? "." : item.path.c_str()));
	}
	FilesystemAuthority resumed;
	okay(FilesystemAuthority::resumeDevelopment(f.root.fd(), f.stage.fd(), f.store.fd(), config, {}, resumed, &pins, &f.seed),
		"resume checked process inventory");
	if (config.handleProfile == NativeHandleProfile::IdentityOnly) {
		RecordedStatus reopened{};
		okay(resumed.statusHeldFile(NativeWorkContext(), *pins.at("renamed"), reopened).error,
			"report a newly held file after clean restart");
		check(reopened.metadata.uid == 0 && reopened.metadata.gid == 0 && reopened.logicalLinks == 2 &&
			reopened.writableFileNumber == held.fields.inode && reopened.nativeSize == held.fields.size,
			"held metadata and file number survive clean restart");
		okay(resumed.statusHeldDirectory(NativeWorkContext(), *pins.at("home"), reopened).error,
			"report a newly held home after clean restart");
		check(reopened.metadata.kind == Kind::Directory && reopened.metadata.uid == 60010 &&
			reopened.metadata.gid == 60020 && reopened.logicalLinks == 2,
			"reopened directory retains the declared owner and guest link count");
	}
	Task other(501, 601);
	Process reader(&other.value);
	auto next = reader.addThread();
	okay(reader.attachDevelopmentFilesystem(context(resumed), 0022), "attach resumed tree");
	StartupFilesystem legacy({}, {}, {}, nullptr);
	uint32_t caps = 0;
	check(reader.readonlyFilesystemCapabilities(next, legacy, caps) == 0 &&
		caps == DSERVER_READONLY_FILESYSTEM_CAP_DEVELOPMENT_PATH_STAT,
		"checked writable attachment negotiates only development path stat");
	ReadonlyDescriptorDisposition route = ReadonlyDescriptorDisposition::Managed;
	check(reader.readonlyFilesystemPathStatDispatch(next, legacy, "/home", PathFinalSymlink::Follow, route, named)
		== -EOPNOTSUPP && route == ReadonlyDescriptorDisposition::Managed && named.fields.size == 999,
		"development observation cannot select a public namespace");
#ifdef DSERVER_TEST_WRITABLE_PUBLIC_STAT
	constexpr char publicPath[] = "/opt/darling-ownership-contracts/writable-stat-fixture/data/renamed";
	reader.markPublicStatFixture(next, reader.eternalID());
	check(reader.readonlyFilesystemCapabilities(next, legacy, caps) == 0 &&
		caps == (DSERVER_READONLY_FILESYSTEM_CAP_DEVELOPMENT_PATH_STAT |
			DSERVER_READONLY_FILESYSTEM_CAP_PATH_STAT_DISPATCH | DSERVER_READONLY_FILESYSTEM_CAP_WRITABLE_FIXTURE_FSTAT),
		"marked fixture negotiates only the selected stat capabilities");
	RecordedStatus selectedDirectory{};
	okay(resumed.statusHeldDirectory(NativeWorkContext(), *pins.at("home"), selectedDirectory).error,
		"select the exact retained home directory");
	reader.markPublicStatFixture(next, reader.eternalID(), 0, selectedDirectory.key);
	check(reader.readonlyFilesystemCapabilities(next, legacy, caps) == 0 &&
		caps == (DSERVER_READONLY_FILESYSTEM_CAP_DEVELOPMENT_PATH_STAT |
			DSERVER_READONLY_FILESYSTEM_CAP_PATH_STAT_DISPATCH | DSERVER_READONLY_FILESYSTEM_CAP_WRITABLE_FIXTURE_FSTAT |
			DSERVER_READONLY_FILESYSTEM_CAP_WRITABLE_FIXTURE_DIRECTORY_FSTAT),
		"marked fixture negotiates directory stat only with an exact selected key");
	okay(reader.readonlyFilesystemDescriptorStat(next, pins.at("home")->descriptor(), named, &legacy),
		"marked fixture reports only the selected registered directory");
	check(named.kind == DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY && named.fields.uid == 60010 &&
		named.fields.gid == 60020 && named.fields.permissions == 0700,
		"selected directory reports independent guest ownership and mode");
	named.fields.size = 999;
	check(reader.readonlyFilesystemDescriptorStat(next, pins.at("")->descriptor(), named, &legacy)
		== -EOPNOTSUPP && named.fields.size == 999, "other registered directories stay refused");
	FD nativeAlias(openat(f.root.fd(), "renamed", O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
	okay(reader.readonlyFilesystemDescriptorStat(next, nativeAlias.fd(), named, &legacy),
		"marked fixture accepts the registered native alias for reporting");
	check(named.fields.uid == 0 && named.fields.gid == 0 && named.fields.inode == held.fields.inode &&
		named.fields.size == held.fields.size && named.fields.links == held.fields.links,
		"descriptor stat observes the declared owner and recorded identity");
	for (auto final : {PathFinalSymlink::Follow, PathFinalSymlink::Retain}) {
		okay(reader.readonlyFilesystemPathStatDispatch(next, legacy, publicPath, final, route, named),
			"marked fixture publishes public pathname metadata");
		check(route == ReadonlyDescriptorDisposition::Managed && named.fields.uid == 0 &&
			named.fields.gid == 0 && named.fields.size == 11 && named.fields.inode == held.fields.inode,
			"public pathname stat reports declared ownership on the retained fixture inode");
	}
	route = ReadonlyDescriptorDisposition::Native;
	named.fields.size = 999;
	check(reader.readonlyFilesystemPathStatDispatch(next, legacy,
			"/opt/darling-ownership-contracts/writable-stat-fixture/neighbor/renamed",
			PathFinalSymlink::Follow, route, named) == -EOPNOTSUPP &&
		reader.readonlyFilesystemPathStatDispatch(next, legacy,
			"/opt/darling-ownership-contracts/writable-stat-fixture/data/unlisted",
			PathFinalSymlink::Follow, route, named) == -ENOENT &&
		reader.readonlyFilesystemPathStatCwd(next, legacy, publicPath,
			PathFinalSymlink::Follow, route, named) == -EOPNOTSUPP &&
		route == ReadonlyDescriptorDisposition::Native && named.fields.size == 999,
		"neighboring scope, unlisted objects and CWD requests preserve output on refusal");
	reader.markPublicStatFixture(next, reader.eternalID(), 1);
	check(reader.readonlyFilesystemDescriptorStat(next, nativeAlias.fd(), named, &legacy) != 0 &&
		named.fields.size == 999, "a stale stat fixture cannot publish descriptor metadata");
	check(reader.readonlyFilesystemPathStatDispatch(next, legacy, publicPath, PathFinalSymlink::Follow, route, named)
		== -EOPNOTSUPP && route == ReadonlyDescriptorDisposition::Native && named.fields.size == 999,
		"a different image epoch cannot use the public fixture");
	reader.markPublicStatFixture(next, reader.eternalID() + 1);
	check(reader.readonlyFilesystemPathStatDispatch(next, legacy, publicPath, PathFinalSymlink::Follow, route, named)
		== -EOPNOTSUPP && route == ReadonlyDescriptorDisposition::Native && named.fields.size == 999,
		"a different process cannot use the public fixture");
	reader.markPublicStatFixture(next, 0);
#endif
	DevelopmentHandle reopened;
	okay(reader.developmentFilesystemOpen(next, "/source", DataAccess::Read, false, reopened), "reopen edited file");
	darling_recorded_path_stat byHandle{}, byPath{}, home{};
	okay(reader.developmentFilesystemStat(next, reopened, byHandle), "stat reopened file");
	okay(reader.developmentFilesystemPathStat(next, "/renamed", PathFinalSymlink::Follow, byPath), "stat resumed alias");
	okay(reader.developmentFilesystemPathStat(next, "/home", PathFinalSymlink::Retain, home), "stat resumed directory");
	for (const auto& value : {byHandle.fields, byPath.fields})
		check(value.inode == held.fields.inode && value.device == held.fields.device && value.links == 2 &&
			value.size == 11 && value.uid == 0 && value.gid == 0 && value.permissions == 0666,
			"restarted process reports persisted identity independently of caller");
	check(home.kind == DARLING_RECORDED_KIND_DIRECTORY && home.fields.uid == 60010 &&
		home.fields.gid == 60020 && home.fields.permissions == 0700, "resumed directory retains distinct owner");
	closeHandle(reader, next, reopened);
	okay(reader.detachDevelopmentFilesystem(), "detach resumed process");
	caps = 0;
	check(reader.readonlyFilesystemCapabilities(next, legacy, caps) == -EOPNOTSUPP && caps == 0,
		"detached process cannot negotiate development or native dispatch");
	okay(resumed.close(), "close resumed process authority");
}

void pathnameOperations(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "process-pathnames");
	fixture.dir("source", metadata(Kind::Directory, 101, 201, 0777));
	fixture.dir("target", metadata(Kind::Directory, 101, 201, 0777));
	fixture.file("source/data", "CONTENT", metadata(Kind::Regular, 101, 201, 0600));
	fixture.file("source/real", "REAL", metadata(Kind::Regular, 102, 202, 0600));
	fixture.symlink("source/link", "data");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "pathname authority");
	Task task, foreignTask(501, 601); Process process(&task.value), foreign(&task.value); foreign.identity = 8;
	auto thread = process.addThread(), other = process.addThread(2, 12), foreignThread = foreign.addThread();
	process._groups = {203};
	okay(process.attachDevelopmentFilesystem(context(authority), 0027, 3), "pathname attachment");
	okay(foreign.attachDevelopmentFilesystem(context(authority), 0022), "foreign pathname attachment");
	DevelopmentHandle source, target, data, foreignDirectory, invalid{};
	okay(process.developmentFilesystemOpenDirectory(thread, "source", false, source), "source anchor");
	okay(process.developmentFilesystemOpenDirectory(thread, "target", false, target), "target anchor");
	okay(process.developmentFilesystemOpen(thread, "data", DataAccess::ReadWrite, false, data, &source), "pathname data");
	okay(foreign.developmentFilesystemOpenDirectory(foreignThread, "source", false, foreignDirectory), "foreign anchor");
	darling_recorded_path_stat unavailable{};
	unavailable.fields.size = 999;
	check(process.developmentFilesystemStat(thread, data, unavailable) == -ENODATA &&
		process.developmentFilesystemPathStat(thread, "data", PathFinalSymlink::Follow, unavailable, &source) == -ENODATA &&
		unavailable.fields.size == 999, "ordinary attachments cannot supply writable reporting without explicit selection");
	RecordedStatus regular{}, link{}, result{};
	check(process.developmentFilesystemPathStatus(thread, "link", PathFinalSymlink::Follow, regular, &source) == 0 &&
		regular.metadata.kind == Kind::Regular && regular.nativeSize == 7 &&
		process.developmentFilesystemPathStatus(thread, "link", PathFinalSymlink::Retain, link, &source) == 0 &&
		link.metadata.kind == Kind::Symlink && link.key != regular.key,
		"Process pathname status preserves explicit follow and retain policies");
	std::string text = "sentinel";
	check(process.developmentFilesystemReadlink(thread, "link", text, &source) == 0 && text == "data",
		"Process readlink returns the literal retained target");
	text = "sentinel"; result.nativeSize = 999;
	check(process.developmentFilesystemReadlink(thread, "data", text, &source) == -EINVAL && text == "sentinel" &&
		process.developmentFilesystemPathStatus(thread, "link", PathFinalSymlink::Reject, result, &source) == -ELOOP && result.nativeSize == 999 &&
		process.developmentFilesystemPathStatus(thread, "", PathFinalSymlink::Follow, result) == -ENOENT && result.nativeSize == 999,
		"pathname refusals preserve caller output and existing resolver errors");
	check(process.developmentFilesystemAccess(thread, "data", R_OK, &source) == -EACCES &&
		process.developmentFilesystemAccess(thread, "real", R_OK, &source) == 0 &&
		process.developmentFilesystemAccess(thread, "data", F_OK, &source) == 0 &&
		process.developmentFilesystemAccess(thread, "data", 8, &source) == -EINVAL,
		"access uses current real IDs while the admitted data grant used effective IDs");
	check(process.developmentFilesystemPathStatus(thread, "/source/data", PathFinalSymlink::Follow, result, &invalid) == 0 &&
		process.developmentFilesystemReadlink(thread, "/source/link", text, &foreignDirectory) == 0,
		"absolute pathname reads ignore invalid and foreign directory arguments");
	check(process.developmentFilesystemPathStatus(thread, "data", PathFinalSymlink::Follow, result, &invalid) == -EBADF &&
		process.developmentFilesystemPathStatus(thread, "data", PathFinalSymlink::Follow, result, &foreignDirectory) == -EBADF &&
		process.developmentFilesystemPathStatus(thread, "data", PathFinalSymlink::Follow, result, &data) == -ENOTDIR,
		"relative pathname selection refuses stale foreign and non-directory anchors");
	check(process.developmentFilesystemMkdir(thread, "newdir", 0777, &target) == 0 &&
		process.developmentFilesystemSymlink(thread, "../source/data", "newlink", &target) == 0,
		"namespace-only creation works while all Process handle slots are occupied");
	okay(process.developmentFilesystemPathStatus(thread, "newdir", PathFinalSymlink::Retain, result, &target), "created directory status");
	check(result.metadata.uid == 101 && result.metadata.gid == 201 && result.metadata.mode == 0750,
		"mkdir receives current guest ownership and creation mask");
	okay(process.developmentFilesystemPathStatus(thread, "newlink", PathFinalSymlink::Retain, result, &target), "created link status");
	check(result.metadata.kind == Kind::Symlink && result.metadata.mode == 0777 &&
		process.developmentFilesystemReadlink(thread, "newlink", text, &target) == 0 && text == "../source/data",
		"symlink preserves literal contents and the authority's unmasked link mode");
	check(process.developmentFilesystemPathChmod(thread, "link", 0640, PathFinalSymlink::Follow, &source) == 0 &&
		process.developmentFilesystemPathChmod(thread, "link", 0600, PathFinalSymlink::Retain, &source) == -EOPNOTSUPP &&
		process.developmentFilesystemChmod(thread, data, 06750) == 0,
		"pathname and retained chmod use the shared authority and explicit symlink policy");
	check(process.developmentFilesystemPathChown(thread, "data", std::nullopt, 203, PathFinalSymlink::Follow, &source) == 0,
		"pathname chown uses the selected supplementary group set");
	okay(process.developmentFilesystemStatus(thread, data, result), "chown status");
	check(result.metadata.uid == 101 && result.metadata.gid == 203 && result.metadata.mode == 0750,
		"chown through a pathname updates the open object and clears set-ID bits");
	process._groups.clear();
	check(process.developmentFilesystemPathChown(thread, "data", std::nullopt, 203, PathFinalSymlink::Follow, &source) == -EPERM &&
		process.developmentFilesystemChown(thread, data, std::nullopt, 201) == 0,
		"metadata calls reselect current groups and retained chown shares that policy");
	process._dtapeTask = &foreignTask.value;
	check(process.developmentFilesystemChmod(thread, data, 0600) == -EPERM &&
		process.developmentFilesystemPathChown(thread, "data", 101, std::nullopt, PathFinalSymlink::Follow, &source) == -EPERM,
		"retained grants do not substitute old task ownership for current metadata credentials");
	process._dtapeTask = &task.value;
	check(process.developmentFilesystemPathChown(thread, "link", std::nullopt, 201, PathFinalSymlink::Retain, &source) == 0 &&
		process.developmentFilesystemReadlink(thread, "link", text, &source) == 0 && text == "data",
		"retained-symlink chown leaves its literal target intact");
	check(process.developmentFilesystemLink(thread, "data", &source, "alias", &target, PathFinalSymlink::Retain) == 0 &&
		process.developmentFilesystemPathStatus(thread, "alias", PathFinalSymlink::Follow, result, &target) == 0 &&
		result.key == regular.key && result.logicalLinks == 2,
		"link uses both retained directory anchors and preserves the object identity");
	check(process.developmentFilesystemRename(thread, "alias", &target, "renamed", &source) == 0 &&
		process.developmentFilesystemPathStatus(thread, "alias", PathFinalSymlink::Follow, result, &target) == -ENOENT &&
		process.developmentFilesystemPathStatus(thread, "renamed", PathFinalSymlink::Follow, result, &source) == 0 && result.key == regular.key,
		"rename moves the selected name between independently retained directories");
	check(process.developmentFilesystemLink(thread, "/source/data", &invalid, "absolute-source", &target, PathFinalSymlink::Follow) == 0 &&
		process.developmentFilesystemRename(thread, "absolute-source", &target, "/target/absolute-target", &foreignDirectory) == 0,
		"each absolute operand independently ignores its own directory argument");
	check(process.developmentFilesystemLink(thread, "data", &source, "bad", &foreignDirectory, PathFinalSymlink::Follow) == -EBADF &&
		process.developmentFilesystemRename(thread, "data", &source, "bad", &invalid) == -EBADF &&
		process.developmentFilesystemPathStatus(thread, "data", PathFinalSymlink::Follow, result, &source) == 0,
		"invalid second anchors refuse both name operations before modifying the source");
	check(process.developmentFilesystemRemove(thread, "newdir", false, &target) == -EISDIR &&
		process.developmentFilesystemRemove(thread, "data", true, &source) == -ENOTDIR &&
		process.developmentFilesystemRemove(thread, "newdir", true, &target) == 0 &&
		process.developmentFilesystemRemove(thread, "newlink", false, &target) == 0,
		"remove forwards the explicit directory intent and removes a link without following it");
	check(process.developmentFilesystemChdir(other, "/target", true) == 0 &&
		process.developmentFilesystemPathStatus(other, "absolute-target", PathFinalSymlink::Follow, result) == 0 &&
		process.developmentFilesystemPathStatus(thread, "absolute-target", PathFinalSymlink::Follow, result) == -ENOENT,
		"pathname consumers reuse the exact calling thread's selected cwd");
	okay(process.developmentFilesystemClearThreadDirectory(other), "clear pathname thread cwd");
	closeHandle(process, thread, data); closeHandle(process, thread, source); closeHandle(process, thread, target);
	closeHandle(foreign, foreignThread, foreignDirectory);
	okay(process.detachDevelopmentFilesystem(), "pathname detach"); okay(foreign.detachDevelopmentFilesystem(), "foreign detach");
	okay(authority.close(), "pathname close");
}

void pairedAnchorAdmission(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "process-paired-anchors");
	fixture.dir("source", metadata(Kind::Directory, 101, 201, 0700));
	fixture.dir("target", metadata(Kind::Directory, 101, 201, 0700)); fixture.file("source/data", "PAIRED");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "paired authority");
	Task task, replacement(501, 601); Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "paired attachment");
	DevelopmentHandle source, target;
	okay(process.developmentFilesystemOpenDirectory(thread, "source", false, source), "paired source");
	okay(process.developmentFilesystemOpenDirectory(thread, "target", false, target), "paired target");
	NativeGate gate; int result = 1;
	std::thread worker([&] { taskReleaseGate = &gate;
		result = process.developmentFilesystemRename(thread, "data", &source, "moved", &target); });
	gate.wait();
	closeHandle(process, thread, source); closeHandle(process, thread, target);
	{ std::unique_lock lock(process._rwlock);
		process._dtapeTask = &replacement.value; process._groups = {601};
		process._lastExecAttempt = 1; process._activeExecAttempt = 1; }
	gate.release(); worker.join();
	check(result == 0 && nativeRead(fixture.root.fd(), "target/moved") == "PAIRED",
		"one admission retains both anchors and credentials across close and later exec checkout");
	RecordedStatus state{};
	check(process.developmentFilesystemPathStatus(thread, "/target/moved", PathFinalSymlink::Follow, state) == -EBUSY,
		"fresh pathname operations refuse the active replacement after an admitted mutation finishes");
	{ std::unique_lock lock(process._rwlock); process._activeExecAttempt = 0; }
	check(process.developmentFilesystemPathStatus(thread, "/target/moved", PathFinalSymlink::Follow, state) == -EACCES,
		"fresh pathname traversal observes replacement credentials rather than the completed snapshot");
	okay(process.detachDevelopmentFilesystem(), "paired detach"); okay(authority.close(), "paired close");
	check(task.value.references == 1 && replacement.value.references == 1,
		"paired admission and refusals balance both task lifetimes");
}

void truncateDescriptions(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "process-truncate"); fixture.file("data", "CONTENT", metadata(Kind::Regular, 101, 201, 06750));
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "truncate authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "truncate attachment");
	DevelopmentHandle data, duplicate, independent, readonly, invalid{};
	okay(process.developmentFilesystemOpen(thread, "data", DataAccess::ReadWrite, false, data), "truncate data");
	okay(process.developmentFilesystemDuplicate(thread, data, duplicate), "truncate duplicate");
	okay(process.developmentFilesystemOpen(thread, "data", DataAccess::ReadWrite, false, independent), "truncate independent");
	okay(process.developmentFilesystemOpen(thread, "data", DataAccess::Read, false, readonly), "truncate readonly");
	uint64_t offset;
	okay(process.developmentFilesystemSeek(thread, data, 5, SeekOrigin::Begin, offset), "set shared cursor");
	okay(process.developmentFilesystemSeek(thread, independent, 2, SeekOrigin::Begin, offset), "set independent cursor");
	okay(process.developmentFilesystemSetStatusFlags(thread, data, DescriptionFlags::Append), "set append status");
	RecordedStatus before{}, after{};
	okay(process.developmentFilesystemStatus(thread, data, before), "before truncate");
	check(process.developmentFilesystemPathTruncate(thread, "/data", 3, PathFinalSymlink::Follow, &invalid) == 0 &&
		readHandle(process, thread, readonly) == "CON", "pathname truncate follows explicit path selection and changes real bytes");
	okay(process.developmentFilesystemStatus(thread, data, after), "after truncate");
	check(after.nativeSize == 3 && after.metadata.contentRevision == before.metadata.contentRevision + 1 && after.metadata.mode == 0750,
		"pathname truncate shares content revision and nonroot set-ID clearing");
	OpenDescriptionStatus shared{}, separate{};
	check(process.developmentFilesystemDescriptionStatus(thread, duplicate, shared) == 0 && shared.offset == 5 && shared.flags == DescriptionFlags::Append &&
		process.developmentFilesystemDescriptionStatus(thread, independent, separate) == 0 && separate.offset == 2 && separate.flags == DescriptionFlags::None,
		"pathname truncate preserves shared and independent offsets and status flags");
	check(process.developmentFilesystemTruncate(thread, readonly, 1) == -EBADF &&
		process.developmentFilesystemTruncate(thread, invalid, 1) == -EBADF && readHandle(process, thread, data) == "CON",
		"retained truncate requires a current writable data grant before changing bytes");
	okay(process.developmentFilesystemChmod(thread, data, 0400), "withdraw future writable opens");
	check(process.developmentFilesystemPathTruncate(thread, "data", 1, PathFinalSymlink::Follow) == -EACCES &&
		process.developmentFilesystemTruncate(thread, duplicate, 5) == 0 && readHandle(process, thread, readonly) == std::string("CON\0\0", 5),
		"pathname truncate rechecks permission while a retained writable grant can extend with zero bytes");
	check(process.developmentFilesystemDescriptionStatus(thread, data, shared) == 0 && shared.offset == 5 && shared.flags == DescriptionFlags::Append &&
		process.developmentFilesystemDescriptionStatus(thread, independent, separate) == 0 && separate.offset == 2,
		"retained truncate also leaves every open description's cursor unchanged");
	check(process.developmentFilesystemTruncate(thread, data, UINT64_MAX) == -EFBIG,
		"retained truncate preserves the authority's size bound");
	closeHandle(process, thread, data); closeHandle(process, thread, duplicate);
	closeHandle(process, thread, independent); closeHandle(process, thread, readonly);
	okay(process.detachDevelopmentFilesystem(), "truncate detach"); okay(authority.close(), "truncate close");
}

void limitsAndIsolation(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "process-limits"); fixture.dir("dir"); fixture.file("file", "FILE");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "limits authority");
	Task task; Process process(&task.value), foreign(&task.value); foreign.identity = 8;
	auto thread = process.addThread(), foreignThread = foreign.addThread();
	check(process.attachDevelopmentFilesystem(context(authority), 0022, 0) == -EINVAL &&
		process.attachDevelopmentFilesystem(context(authority), 0022, 257) == -EINVAL &&
		process.attachDevelopmentFilesystem(context(authority), 0022, 1, 65) == -EINVAL,
		"explicit development capacities reject zero and over-limit values");
	okay(process.attachDevelopmentFilesystem(context(authority), 0022, 1, 1), "bounded attachment");
	okay(foreign.attachDevelopmentFilesystem(context(authority), 0022), "distinct process attachment");
	DevelopmentHandle handle, output{3, 4, 5}, sentinel = output;
	okay(process.developmentFilesystemOpen(thread, "file", DataAccess::Read, false, handle), "fill table");
	check(process.developmentFilesystemDuplicate(thread, handle, output) == -EMFILE && same(output, sentinel),
		"duplicate refuses exhausted table before changing output");
	check(process.developmentFilesystemCreate(thread, "must-not-exist", 0600, DataAccess::ReadWrite, false, output) == -EMFILE &&
		faccessat(fixture.root.fd(), "must-not-exist", F_OK, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT,
		"create reserves a table slot before native namespace mutation");
	std::vector<uint8_t> content;
	check(foreign.developmentFilesystemRead(foreignThread, handle, 0, 10, content) == -EBADF &&
		process.developmentFilesystemRead(foreignThread, handle, 0, 10, content) == -ESRCH,
		"foreign process handle and unrelated registered-thread owner both refuse");
	closeHandle(process, thread, handle);
	okay(process.developmentFilesystemChdir(thread, "dir", true), "fill override slot");
	auto other = process.addThread(2, 12);
	check(process.developmentFilesystemChdir(other, "dir", true) == -ENOSPC,
		"thread override capacity has an explicit independent bound");
	thread.reset(); auto replacement = process.addThread(1, 21);
	check(process.developmentFilesystemChdir(replacement, "dir", true) == 0,
		"expired thread override slot can be reused by an exact new identity");
	okay(process.developmentFilesystemClearThreadDirectory(replacement), "clear reused override");
	okay(process.detachDevelopmentFilesystem(), "detach bounded attachment");
	okay(process.attachDevelopmentFilesystem(context(authority), 0022, 1), "reattach same authority");
	okay(process.developmentFilesystemOpen(replacement, "file", DataAccess::Read, false, output), "new-epoch handle");
	check(output.attachment != handle.attachment && process.developmentFilesystemRead(replacement, handle, 0, 10, content) == -EBADF,
		"new attachment never revives an older opaque handle"); closeHandle(process, replacement, output);
	process.exhaustHandleIDs();
	check(process.developmentFilesystemOpen(replacement, "file", DataAccess::Read, false, output) == -EOVERFLOW,
		"opaque serial exhaustion fails without wraparound");
	okay(process.detachDevelopmentFilesystem(), "detach exhausted IDs");
	process._lastFilesystemAttachment = std::numeric_limits<uint64_t>::max();
	check(process.attachDevelopmentFilesystem(context(authority), 0022) == -EOVERFLOW,
		"attachment identity exhaustion also refuses instead of reusing names");
	okay(foreign.detachDevelopmentFilesystem(), "detach second process");
	okay(authority.close(), "limits authority close");
}

void coherentRetry(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "process-retry"); fixture.dir("old"); fixture.dir("new");
	fixture.file("old/data", "OLD"); fixture.file("new/data", "NEW", metadata(Kind::Regular, 701, 801, 0600));
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "retry authority");
	Task old, newer(701, 801); Process process(&old.value); auto thread = process.addThread();
	process._groups = {202, 203};
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "retry attachment");
	okay(process.developmentFilesystemChdir(thread, "old"), "old cwd");
	ProcessOperation captured;
	{ std::lock_guard lock(taskMutex); selectedTask = nullptr; }
	task_lock(&old.value.xnu_task);
	int result = 1;
	std::thread reader([&] { result = process._selectDevelopmentFilesystem(thread, nullptr, captured); });
	{ std::unique_lock lock(taskMutex); taskChanged.wait(lock, [&] { return selectedTask == &old.value; }); }
	{
		std::unique_lock lock(process._rwlock); process._dtapeTask = &newer.value; process._groups = {802, 803};
	}
	okay(process.developmentFilesystemChdir(thread, "/new"), "changed cwd while old task blocks");
	uint16_t previous; okay(process.developmentFilesystemUmask(thread, 0077, previous), "changed mask while old task blocks");
	task_unlock(&old.value.xnu_task); reader.join();
	auto sampled = process.sampled(captured);
	check(result == 0 && sampled.realUid == 702 && sampled.effectiveUid == 701 && sampled.realGid == 802 &&
		sampled.effectiveGid == 801 && sampled.supplementaryGroups == std::vector<uint32_t>({802, 803}) && sampled.umask == 0077,
		"task wait retries current IDs groups and mask as one coherent selection");
	std::vector<uint8_t> capturedBytes;
	check(process.capturedPathRead(captured, "data", capturedBytes) == 0 && capturedBytes == bytes("NEW"),
		"the same retried snapshot retains the changed cwd with its selected credentials");
	DevelopmentHandle handle;
	okay(process.developmentFilesystemOpen(thread, "data", DataAccess::Read, false, handle), "new cwd read");
	check(readHandle(process, thread, handle) == "NEW", "retried context selects current retained cwd"); closeHandle(process, thread, handle);
	captured = {};
	process._dtapeTask = &old.value;
	okay(process.developmentFilesystemOpen(thread, "/old/data", DataAccess::Read, false, handle), "handle before contended selection");
	{ std::lock_guard lock(taskMutex); selectedTask = nullptr; }
	task_lock(&old.value.xnu_task);
	std::thread handleWaiter([&] { result = process._selectDevelopmentFilesystem(thread, &handle, captured); });
	{ std::unique_lock lock(taskMutex); taskChanged.wait(lock, [&] { return selectedTask == &old.value; }); }
	{ std::unique_lock lock(process._rwlock); process._dtapeTask = &newer.value; }
	closeHandle(process, thread, handle);
	task_unlock(&old.value.xnu_task); handleWaiter.join();
	check(result == -EBADF, "contended selection rechecks the handle table after an intervening close");
	for (int variant = 0; variant < 5; ++variant) {
		process._dtapeTask = &old.value;
		{ std::lock_guard lock(taskMutex); selectedTask = nullptr; }
		task_lock(&old.value.xnu_task);
		std::thread waiter([&] { result = process._selectDevelopmentFilesystem(thread, nullptr, captured); });
		{ std::unique_lock lock(taskMutex); taskChanged.wait(lock, [&] { return selectedTask == &old.value; }); }
		{
			std::unique_lock lock(process._rwlock);
			if (variant == 0) process._dead = true;
			if (variant == 1) process._activeExecAttempt = 1;
			if (variant == 2) process._pendingExecAttempts.emplace(1, nullptr);
			if (variant == 3) process._threads.erase(thread->nsid());
			if (variant == 4) process._dtapeTask = nullptr;
		}
		task_unlock(&old.value.xnu_task); waiter.join();
		check(result == ((variant == 1 || variant == 2) ? -EBUSY : -ESRCH),
			"blocked selector rechecks death exec registered-thread identity or missing task");
		process._dead = false; process._activeExecAttempt = 0; process._pendingExecAttempts.clear();
		process._threads[thread->nsid()] = thread; process._dtapeTask = &old.value;
	}
	process.lifetimeWriter.reset();
	check(process._selectDevelopmentFilesystem(thread, nullptr, captured) == -ESRCH,
		"observed native lifetime closure refuses before delayed Process death notification");
	okay(process.detachDevelopmentFilesystem(), "retire after lifetime closure");
	okay(authority.close(), "retry authority close");
	check(old.value.references == 1 && newer.value.references == 1, "all contended and refused selections balance task retains");
}

void publicationAndFailures(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "process-publication"); fixture.file("file", "UNCHANGED");
	FilesystemAuthority authority; auto fault = std::make_shared<OneFault>();
	okay(fixture.admit(authority, fault, config), "publication authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022, 1), "publication attachment");
	DevelopmentHandle handle{5, 6, 7}, prior = handle;
	NativeGate gate; nativeGate = &gate; int result = 1;
	std::thread opening([&] { result = process.developmentFilesystemOpen(thread, "file", DataAccess::Read, false, handle); });
	gate.wait(); auto replacement = process.addThread(thread->nsid(), 22); gate.release(); opening.join();
	check(result == -ESRCH && same(handle, prior), "open completion refuses a replaced registered Thread and preserves output");
	check(process.developmentFilesystemOpen(replacement, "file", DataAccess::Read, false, handle) == 0,
		"failed completion releases its preallocated reservation"); closeHandle(process, replacement, handle);
	NativeGate execGate; nativeGate = &execGate; prior = handle;
	std::thread checkout([&] { result = process.developmentFilesystemOpen(replacement, "file", DataAccess::Read, false, handle); });
	execGate.wait();
	{ std::unique_lock lock(process._rwlock); ++process._lastExecAttempt; }
	execGate.release(); checkout.join();
	check(result == -ESTALE && same(handle, prior), "even a canceled intervening checkout invalidates a delayed handle publication");
	process._groups = {201}; allocationFailureObserved = false; failNextAllocation = true;
	result = process.developmentFilesystemOpen(replacement, "file", DataAccess::Read, false, handle);
	const bool failedAllocation = allocationFailureObserved; failNextAllocation = false;
	check(result == -ENOMEM && failedAllocation && same(handle, prior),
		"actual credential-vector allocation failure happens after unlock and preserves output");
	const std::string newName = "allocation-refusal-before-native-creation";
	process._groups.clear(); allocationFailureObserved = false; failNextAllocation = true;
	result = process.developmentFilesystemCreate(replacement, newName, 0600, DataAccess::ReadWrite, false, handle);
	const bool failedOpen = allocationFailureObserved; failNextAllocation = false;
	check(result == -ENOMEM && failedOpen && same(handle, prior),
		"actual open preparation allocation failure retires a reserved slot without table publication");
	check(authority.state() == ComponentState::ActiveDevelopment &&
		faccessat(fixture.root.fd(), newName.c_str(), F_OK, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT,
		"pre-native allocation refusal leaves the authority active and creates no name");
	okay(process.developmentFilesystemOpen(replacement, "file", DataAccess::ReadWrite, false, handle), "open after allocation refusal");
	ProcessOperation captured; okay(process._selectDevelopmentFilesystem(replacement, &handle, captured), "capture before poison");
	fault->arm(FaultPoint::RecordWrite);
	check(process.developmentFilesystemWrite(replacement, handle, 0, bytes("MUTATED")) == -EIO && fault->hits == 1,
		"real record-publication failure keeps existing uncertain-mutation outcome");
	std::vector<uint8_t> output = bytes("prior");
	check(process.developmentFilesystemRead(replacement, handle, 0, 20, output) == -EUCLEAN && output == bytes("prior") &&
		process.capturedRead(captured, output) == -EUCLEAN,
		"authority poisoning withdraws fresh and already-captured managed reads");
	captured = {}; closeHandle(process, replacement, handle);
	okay(process.detachDevelopmentFilesystem(), "detach poisoned session");
}

void retainedThreadLifetime(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "process-thread-lifetime"); fixture.dir("dir"); fixture.file("file", "FILE");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "Thread lifetime authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "Thread lifetime attachment");
	for (int variant = 0; variant < 3; ++variant) {
		DevelopmentHandle output{77, 88, 99}, prior = output;
		{
			std::unique_lock lock(thread->_rwlock);
			if (variant == 0) thread->_dead = true;
			if (variant == 1) thread->_releaseScheduled = true;
			if (variant == 2) thread->_dtapeThread = nullptr;
		}
		int result = process.developmentFilesystemOpen(thread, "file", DataAccess::Read, false, output);
		check(result == -ESRCH && same(output, prior),
			"retained Thread death release or disposal refuses despite unchanged Process map owner");
		{
			std::unique_lock lock(thread->_rwlock);
			thread->_dead = false; thread->_releaseScheduled = false; thread->_dtapeThread = thread.get();
		}
		if (result == 0) closeHandle(process, thread, output); // Preserve cleanup for earlier-candidate discrimination.
	}
	for (bool changingDirectory : {false, true}) {
		NativeGate gate; nativeGate = &gate; DevelopmentHandle output{77, 88, 99}, prior = output; int result = 1;
		std::thread worker([&] {
			result = changingDirectory ? process.developmentFilesystemChdir(thread, "dir") :
				process.developmentFilesystemOpen(thread, "file", DataAccess::Read, false, output);
		});
		gate.wait();
		{ std::unique_lock lock(thread->_rwlock); thread->_dead = true; }
		gate.release(); worker.join();
		check(result == -ESRCH && same(output, prior),
			"Thread death during resolver work refuses delayed cwd or handle publication");
		{ std::unique_lock lock(thread->_rwlock); thread->_dead = false; }
		if (!changingDirectory && result == 0) closeHandle(process, thread, output);
		DevelopmentHandle file;
		int rootResult = process.developmentFilesystemOpen(thread, "file", DataAccess::Read, false, file);
		check(rootResult == 0, "refused delayed cwd publication preserves previous process cwd");
		if (rootResult == 0) closeHandle(process, thread, file);
		if (changingDirectory) okay(process.developmentFilesystemChdir(thread, "/"), "restore earlier-candidate cwd");
	}
	okay(process.detachDevelopmentFilesystem(), "Thread lifetime detach");
	okay(authority.close(), "Thread lifetime authority close");
}

enum class ForkDirectory { Unbound, Process, Caller };

void preparedFork(const std::string& base, ComponentVolume config, ForkDirectory directory) {
	const char* name = directory == ForkDirectory::Unbound ? "process-prepared-fork" :
		directory == ForkDirectory::Process ? "process-fallback-fork" : "process-thread-fork";
	Fixture fixture(base, name); fixture.dir("work"); fixture.dir("later");
	fixture.file("work/data", "ABCDEFGH"); fixture.file("work/flagged", "FLAGGED");
	fixture.file("later/data", "LATER");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "fork authority");
	Task parentTask, childTask;
	auto parent = std::make_shared<Process>(&parentTask.value), child = std::make_shared<Process>(&childTask.value);
	child->identity = 8; child->nativeID = 1902;
	auto thread = parent->addThread();
	parent->_groups = {201, 202};
	okay(parent->attachDevelopmentFilesystem(context(authority), 0027, 4), "fork parent attachment");
	okay(parent->developmentFilesystemChdir(thread, "/work"), "fork parent cwd");
	// Force distinct parent/child attachment epochs as well as Process IDs.
	okay(child->attachDevelopmentFilesystem(context(authority), 0), "prior child attachment");
	okay(child->detachDevelopmentFilesystem(), "retire prior child attachment");
	DevelopmentHandle data, flagged;
	okay(parent->developmentFilesystemOpen(thread, "data", DataAccess::ReadWrite, false, data), "fork data");
	okay(parent->developmentFilesystemOpen(thread, "flagged", DataAccess::Read, true, flagged), "fork flagged");
	std::vector<uint8_t> bytes;
	okay(parent->developmentFilesystemReadSequential(thread, data, 2, bytes), "advance before fork");
	std::shared_ptr<const ForkCredentials> captured;
	auto sibling = parent->addThread(2, 12);
	okay(parent->developmentFilesystemChdir(sibling, "/later", true), "sibling sets a private cwd");
	check(parent->tryCaptureForkCredentials(captured) == -EOPNOTSUPP && !captured,
		"an unbound fork cannot choose a cwd while a sibling has a live override");
	Process foreign(&childTask.value);
	auto outsider = foreign.addThread();
	check(parent->tryCaptureForkCredentials(captured, outsider) == -ESRCH && !captured,
		"a foreign Thread with matching numeric IDs cannot select a fork directory");
	sibling->_dead = true;
	check(parent->tryCaptureForkCredentials(captured, sibling) == -ESRCH && !captured,
		"a dead Thread cannot select its retained directory");
	sibling.reset();
	check(parent->tryCaptureForkCredentials(captured) == 0 && captured && captured->filesystem &&
		captured->values.ids.effective_uid == 101 && captured->groups == std::vector<uint32_t>({201, 202}),
		"after the sibling exits, fork captures the process cwd with current task IDs and groups");
	require(captured && captured->filesystem, "prepared filesystem snapshot exists");
	if (directory != ForkDirectory::Unbound) {
		sibling = parent->addThread(2, 12);
		okay(parent->developmentFilesystemChdir(sibling, "/later", true), "replacement sibling cwd");
		if (directory == ForkDirectory::Caller) {
			okay(parent->developmentFilesystemChdir(thread, "/later"), "move process cwd before thread fork");
			okay(parent->developmentFilesystemChdir(thread, "/work", true), "set forking thread cwd");
		}
		check(parent->tryCaptureForkCredentials(captured, thread) == 0 && captured && captured->filesystem,
			"capture the caller's effective directory despite a sibling override");
		require(captured && captured->filesystem, "caller-bound snapshot exists");
		if (directory == ForkDirectory::Caller)
			okay(parent->developmentFilesystemClearThreadDirectory(thread), "clear parent override after capture");
		sibling.reset();
	}
	FD client; auto reservation = ForkReservation::create(captured, client);
	auto consumed = reservation->consume(client.fd(), child->id(), false, child);
	check(consumed.result == ForkReservation::ConsumeResult::Success && consumed.completion.installed() == -EBUSY,
		"consumed reservation cannot report installation before its managed table is installed");
	// Parent changes occur after preparation and before child installation.
	okay(parent->developmentFilesystemChdir(thread, "/later"), "change parent after capture");
	uint16_t previous = 0;
	okay(parent->developmentFilesystemUmask(thread, 0077, previous), "change parent mask after capture");
	okay(parent->developmentFilesystemSetCloseOnExec(thread, data, true), "change parent descriptor bit");
	closeHandle(*parent, thread, flagged);
	parent->_groups = {999}; parentTask.value.credentials.effective_uid = 707;
	Process stranger(&childTask.value); stranger.identity = 9; stranger.nativeID = 1999;
	const DevelopmentHandle sentinel{99, 88, 77}; std::vector<DevelopmentHandle> inherited{sentinel};
	check(stranger.installDevelopmentForkFilesystem(consumed.completion, inherited) == -ESRCH &&
		inherited.size() == 1 && same(inherited[0], sentinel),
		"an unbound child cannot take or consume the captured managed table");
	check(child->installDevelopmentForkFilesystem(consumed.completion, inherited) == 0 && inherited.size() == 2,
		"the bound child installs the captured table once without resampling its parent");
	auto childThread = child->addThread(2, 12);
	require(inherited.size() == 2, "two inherited entries");
	auto inheritedFor = [&](const DevelopmentHandle& source) {
		for (const auto& handle : inherited) if (handle.serial == source.serial) return handle;
		throw std::runtime_error("missing inherited serial");
	};
	const auto childData = inheritedFor(data), childFlagged = inheritedFor(flagged);
	bool closeOnExec = false;
	check(childData.process == child->eternalID() && childData.attachment != data.attachment &&
		childData.serial == data.serial &&
		child->developmentFilesystemRead(childThread, data, 0, 1, bytes) == -EBADF &&
		parent->developmentFilesystemRead(thread, childData, 0, 1, bytes) == -EBADF,
		"inherited handles preserve serial correspondence and reject parent or foreign attachment tokens");
	check(child->developmentFilesystemGetCloseOnExec(childThread, childData, closeOnExec) == 0 && !closeOnExec &&
		child->developmentFilesystemGetCloseOnExec(childThread, childFlagged, closeOnExec) == 0 && closeOnExec &&
		readHandle(*child, childThread, childFlagged) == "FLAGGED",
		"captured descriptor flags and grants survive later parent flag changes and close");
	check(child->developmentFilesystemReadSequential(childThread, childData, 2, bytes) == 0 &&
		std::string(bytes.begin(), bytes.end()) == "CD" &&
		parent->developmentFilesystemReadSequential(thread, data, 2, bytes) == 0 &&
		std::string(bytes.begin(), bytes.end()) == "EF",
		"forked entries share their existing open-description cursor across parent and child");
	OpenDescriptionStatus description{};
	check(child->developmentFilesystemSetStatusFlags(childThread, childData, DescriptionFlags::Append) == 0 &&
		parent->developmentFilesystemDescriptionStatus(thread, data, description) == 0 && description.flags == DescriptionFlags::Append,
		"forked entries share open-description status flags without sharing descriptor flags");
	DevelopmentHandle created;
	RecordedStatus status{};
	check(child->developmentFilesystemCreate(childThread, "child-created", 0666, DataAccess::ReadWrite, false, created) == 0 &&
		child->developmentFilesystemStatus(childThread, created, status) == 0 && status.metadata.mode == 0640 &&
		status.metadata.uid == 101 && faccessat(fixture.root.fd(), "work/child-created", F_OK, 0) == 0 &&
		faccessat(fixture.root.fd(), "later/child-created", F_OK, 0) < 0,
		"child uses the prepared cwd and umask with captured credentials after its parent changes");
	check(consumed.completion.installed() == 0 && consumed.completion.installed() == -EALREADY &&
		child->installDevelopmentForkFilesystem(consumed.completion, inherited) == -EALREADY &&
		reservation->consume(client.fd(), child->id(), false, child).result == ForkReservation::ConsumeResult::AlreadyConsumed &&
		reservation->completionStatus(parent)->installedAndNotified(),
		"installation and reservation completion are exact-once and remain recorded for the issuer");
	closeHandle(*child, childThread, childData); closeHandle(*child, childThread, childFlagged);
	closeHandle(*child, childThread, created); closeHandle(*parent, thread, data);
	okay(child->detachDevelopmentFilesystem(), "fork child detach");
	okay(parent->detachDevelopmentFilesystem(), "fork parent detach");
	consumed.credentials.reset(); captured.reset(); reservation.reset();
	drainPreparedCleanup();
	check(parentTask.value.references == 1, "prepared fork task ownership retires through the existing outside-lock cleanup path");
	okay(authority.close(), "fork authority close");
}

void forkLifetime() {
	Task task;
	auto parent = std::make_shared<Process>(&task.value);
	std::shared_ptr<const ForkCredentials> captured;
	auto expect = [&](int status, const char* label) {
		int result = parent->tryCaptureForkCredentials(captured);
		check(result == status && (status ? !captured : captured && !captured->filesystem), label);
		captured.reset();
		drainPreparedCleanup();
		check(task.value.references == 1, "no retained task escapes the lifetime check");
	};
	expect(0, "a live credential-only parent supports fork preparation");
	parent->_pendingExecAttempts.emplace(1, nullptr);
	expect(-EBUSY, "a credential-only capture cannot race exec checkout");
	parent->_pendingExecAttempts.clear();
	parent->_activeExecAttempt = 1;
	expect(-EBUSY, "a credential-only capture cannot race replacement publication");
	parent->_activeExecAttempt = 0;
	signalExitOnUnlock = parent->lifetimeWriter->fd();
	expect(-ESRCH, "exit during the task snapshot prevents publishing fork state");
	signalExitOnUnlock = -1;
	expect(-ESRCH, "a signalled lifetime pipe refuses capture before the death callback");
	char byte;
	require(read(parent->_pidfd->fd(), &byte, 1) == 1 && byte == 'x', "fork capture never consumes the lifetime event");
	parent->lifetimeWriter.reset();
	expect(-ESRCH, "a closed lifetime writer refuses a credential-only snapshot");
	parent->_pidfd = std::make_shared<FD>();
	expect(-ESRCH, "an empty descriptor owner cannot represent a live process");
	parent->_pidfd.reset();
	expect(-ESRCH, "a missing native lifetime refuses capture");

	// Hold the native PID until pidfd_open completes, even if the child exits first.
	pid_t pid = fork();
	if (!pid) _exit(0);
	require(pid > 0, "create real process for pidfd exit observation");
	FD lifetime(syscall(SYS_pidfd_open, pid, 0));
	int status;
	require(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status), "reap native child");
	require(lifetime.fd() >= 0, "retain native pidfd");
	parent->nativeID = pid;
	parent->_pidfd = std::make_shared<FD>(std::move(lifetime));
	expect(-ESRCH, "an exited pidfd refuses capture before registry retirement");
}

void forkRefusalAndCancellation(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "process-fork-refusal"); fixture.dir("work"); fixture.file("data", "DATA");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "fork refusal authority");
	Task task; auto parent = std::make_shared<Process>(&task.value); auto thread = parent->addThread();
	okay(parent->attachDevelopmentFilesystem(context(authority), 0022), "fork refusal attachment");
	std::shared_ptr<const ForkCredentials> captured;
	okay(parent->developmentFilesystemChdir(thread, "work", true), "unsupported thread cwd");
	check(parent->tryCaptureForkCredentials(captured) == -EOPNOTSUPP && !captured,
		"development fork preparation explicitly refuses unspecified thread-cwd inheritance");
	okay(parent->developmentFilesystemClearThreadDirectory(thread), "clear unsupported cwd");
	allocationFailureObserved = false; failNextAllocation = true;
	const int captureFailure = parent->tryCaptureForkCredentials(captured);
	failNextAllocation = false;
	check(captureFailure == -ENOMEM && allocationFailureObserved && !captured && task.value.references == 1,
		"filesystem snapshot allocation failure retains neither a partial output nor an extra task reference");
	NativeGate gate; nativeGate = &gate; DevelopmentHandle opened; int openResult = 1;
	std::thread opening([&] { openResult = parent->developmentFilesystemOpen(thread, "data", DataAccess::Read, false, opened); });
	gate.wait();
	check(parent->tryCaptureForkCredentials(captured) == -EAGAIN && !captured,
		"a reserved unpublished handle prevents an incomplete fork snapshot");
	gate.release(); opening.join(); okay(openResult, "finish pending open");
	pthread_mutex_lock(&task.value.xnu_task.lock);
	check(parent->tryCaptureForkCredentials(captured) == -EAGAIN && !captured,
		"task credential contention refuses coherently without waiting inside the Process lock");
	pthread_mutex_unlock(&task.value.xnu_task.lock);
	parent->_pendingExecAttempts.emplace(1, nullptr);
	check(parent->tryCaptureForkCredentials(captured) == -EBUSY && !captured,
		"managed fork preparation refuses an unresolved exec checkout");
	parent->_pendingExecAttempts.clear();
	okay(parent->tryCaptureForkCredentials(captured), "captured state for failures");
	{
		Task firstTask, reusedTask;
		auto first = std::make_shared<Process>(&firstTask.value);
		auto reused = std::make_shared<Process>(&reusedTask.value);
		first->identity = 8; reused->identity = 9;
		first->nativeID = reused->nativeID = 1902;
		FD client; auto reservation = ForkReservation::create(captured, client);
		auto consumed = reservation->consume(client.fd(), first->id(), false, first);
		std::vector<DevelopmentHandle> output;
		pthread_mutex_lock(&firstTask.value.xnu_task.lock);
		int busy = first->installDevelopmentForkFilesystem(consumed.completion, output);
		pthread_mutex_unlock(&firstTask.value.xnu_task.lock);
		check(busy == -EAGAIN && output.empty() && !first->_developmentFilesystem,
			"credential contention preserves the exact pending child without partial publication");
		check(reused->installDevelopmentForkFilesystem(consumed.completion, output) == -ESRCH &&
			output.empty() && !reused->_developmentFilesystem &&
			reservation->completionStatus(parent)->phase == ForkReservation::Phase::Installing,
			"a recycled PID cannot take the original child's filesystem or spend its installation");
		check(first->installDevelopmentForkFilesystem(consumed.completion, output) == 0 &&
			output.size() == 1 && output[0].process == first->eternalID() &&
			consumed.completion.installed() == 0 && reservation->completionStatus(parent)->installedAndNotified(),
			"only the original child can resume after contention and a rejected same-PID attempt");
		require(output.size() == 1, "retry inherited one open description");
		auto firstThread = first->addThread(2, 12);
		closeHandle(*first, firstThread, output.front());
		okay(first->detachDevelopmentFilesystem(), "retried child detach");
	}
	for (int variant = 0; variant < 4; ++variant) {
		Task childTask;
		auto pending = std::make_shared<Process>(&childTask.value);
		auto& child = *pending; child.identity = 8; child.nativeID = 1902;
		if (variant == 1) okay(child.attachDevelopmentFilesystem(context(authority), 0), "occupied child");
		if (variant == 2) child._dead = true;
		if (variant == 3) child._lastFilesystemAttachment = std::numeric_limits<uint64_t>::max();
		FD client; auto reservation = ForkReservation::create(captured, client);
		auto consumed = reservation->consume(client.fd(), child.id(), false, pending);
		DevelopmentHandle sentinel{9, 8, 7}; std::vector<DevelopmentHandle> output{sentinel};
		if (variant == 0) failNextAllocation = true;
		int result = child.installDevelopmentForkFilesystem(consumed.completion, output);
		const int expected = variant == 0 ? -ENOMEM : variant == 1 ? -EBUSY : variant == 2 ? -ESRCH : -EOVERFLOW;
		auto status = reservation->completionStatus(parent);
		check(result == expected && output.size() == 1 && same(output[0], sentinel) && status &&
			status->phase == ForkReservation::Phase::Failed && status->error == expected &&
			consumed.completion.installed() == -EALREADY &&
			child.installDevelopmentForkFilesystem(consumed.completion, output) == -EALREADY,
			"allocation occupation death or epoch exhaustion cancels installation without output changes or replay");
		if (variant == 1) okay(child.detachDevelopmentFilesystem(), "occupied child cleanup");
	}
	{
		FD client; auto reservation = ForkReservation::create(captured, client);
		{ auto consumed = reservation->consume(client.fd(), 1902, false, std::make_shared<Process>(&task.value)); }
		auto status = reservation->completionStatus(parent);
		check(status && status->phase == ForkReservation::Phase::Failed && status->error == -ECANCELED,
			"losing an unfinished completion cancels the prepared filesystem ownership");
	}
	{
		FD client; auto reservation = ForkReservation::create(captured, client);
		client = FD();
		check(reservation->abandonIfUnreferenced() && reservation->completionStatus(parent)->phase == ForkReservation::Phase::Abandoned,
			"closing the last reservation writer abandons its unconsumed managed snapshot");
	}
	captured.reset(); drainPreparedCleanup();
	closeHandle(*parent, thread, opened); okay(parent->detachDevelopmentFilesystem(), "fork refusal detach");
	okay(authority.close(), "fork refusal authority close");
}

void successfulExecFilesystem(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "process-exec-filesystem"); fixture.dir("work"); fixture.dir("override");
	fixture.file("work/data", "WORK"); fixture.file("work/flagged", "FLAGGED");
	fixture.file("override/data", "OVERRIDE");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "exec authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0027, 4), "exec filesystem attach");
	okay(process.developmentFilesystemChdir(thread, "work"), "exec cwd");
	DevelopmentHandle kept, flagged, directory;
	okay(process.developmentFilesystemOpen(thread, "data", DataAccess::ReadWrite, false, kept), "exec kept descriptor");
	okay(process.developmentFilesystemOpen(thread, "flagged", DataAccess::Read, true, flagged), "exec CLOEXEC descriptor");
	okay(process.developmentFilesystemOpenDirectory(thread, ".", true, directory), "exec CLOEXEC directory");
	ProcessOperation admitted;
	okay(process._selectDevelopmentFilesystem(thread, &flagged, admitted), "admit before exec");
	okay(process.developmentFilesystemChdir(thread, "/override", true), "exec old thread override");
	std::vector<uint8_t> bytes;
	RecordedStatus status{};
	okay(process.developmentFilesystemReadSequential(thread, kept, 2, bytes), "exec cursor before checkout");
	const dtape_credentials_t beforeExec = task.value.credentials;
	task.value.credentials_tainted = true;
	auto checkCredentials = [&](const dtape_credentials_t& expected, const char* message) {
		check(dtape_credentials_equal(&task.value.credentials, &expected) &&
			task.value.credentials_tainted && task.value.notifications == 0, message);
	};
	process._lastExecAttempt = 1; process._pendingExecAttempts.emplace(1, nullptr);
	process.noteExecFailed(1);
	checkCredentials(beforeExec, "failed checkout preserves the full credential tuple and history");
	check(process.closeOnExec(flagged) && readHandle(process, thread, flagged) == "FLAGGED",
		"returning exec failure preserves the existing CLOEXEC entry");
	process._lastExecAttempt = 2; process._pendingExecAttempts.emplace(2, nullptr);
	DevelopmentHandle cancelledCwd;
	check(process.cancelExecCheckout(process.eternalID(), 2) == 0 && process.closeOnExec(flagged) &&
		process.developmentFilesystemOpen(thread, "data", DataAccess::Read, false, cancelledCwd) == 0 &&
		readHandle(process, thread, cancelledCwd) == "OVERRIDE",
		"acknowledged exec cancellation preserves managed descriptors and cwd selection");
	closeHandle(process, thread, cancelledCwd);
	checkCredentials(beforeExec, "cancelled checkout does not commit saved IDs");
	// Exact completion preconditions, then a forced retirement allocation fault.
	process._lastExecAttempt = 3; process._activeExecAttempt = 3;
	check(process.completeExecReplacement(process.eternalID(), 3) == -EBUSY && process.closeOnExec(flagged),
		"an unfinished replacement cannot consume close-on-exec state");
	process._execReplacementReady = true;
	check(process.completeExecReplacement(process.eternalID() + 1, 3) == -ESRCH &&
		process.completeExecReplacement(process.eternalID(), 2) == -ESTALE && process.closeOnExec(flagged),
		"foreign and stale exec completions leave the prepared descriptor table intact");
	failNextAllocation = true; allocationFailureObserved = false;
	int allocationResult = process.completeExecReplacement(process.eternalID(), 3);
	const bool retirementAllocationFailed = allocationFailureObserved;
	// A predecessor that does not prepare storage must reach the assertion;
	// its still-armed injector must not escape into the diagnostic itself.
	failNextAllocation = false;
	check(allocationResult == -ENOMEM && retirementAllocationFailed && process._activeExecAttempt == 3 &&
		process.closeOnExec(flagged) && process.execNotifications == 0,
		"retirement storage failure preserves the active attempt and descriptor table for retry");
	checkCredentials(beforeExec, "refused and allocation-failed completions do not commit saved IDs");
	check(process.completeExecReplacement(process.eternalID(), 3) == 0 && process.execNotifications == 1 &&
		process.developmentFilesystemRead(thread, flagged, 0, 1, bytes) == -EBADF &&
		process.developmentFilesystemStatus(thread, directory, status) == -EBADF,
		"the exact successful exec consumes both data and directory close-on-exec entries");
	check(process.capturedRead(admitted, bytes) == 0 && std::string(bytes.begin(), bytes.end()) == "FLAGGED",
		"an operation admitted before successful exec retains its own object grant");
	const dtape_credentials_t afterExec = {102, 101, 101, 202, 201, 201};
	checkCredentials(afterExec, "ordinary completion saves effective IDs without clearing taint or publishing tokens");
	admitted = ProcessOperation();
	check(process.developmentFilesystemReadSequential(thread, kept, 2, bytes) == 0 &&
		std::string(bytes.begin(), bytes.end()) == "RK",
		"successful exec preserves non-CLOEXEC open descriptions and their cursor");
	DevelopmentHandle relative;
	check(process.developmentFilesystemOpen(thread, "data", DataAccess::Read, false, relative) == 0 &&
		readHandle(process, thread, relative) == "WORK" && relative.serial > directory.serial,
		"exec retires old thread cwd overrides while retaining process cwd and monotonic handle identity");
	// A replay must not overwrite saved IDs established since the last commit.
	task.value.credentials.saved_uid = 107;
	task.value.credentials.saved_gid = 207;
	const auto afterChange = task.value.credentials;
	uint16_t previous = 0;
	check(process.developmentFilesystemUmask(thread, 0022, previous) == 0 && previous == 0027 &&
		process.completeExecReplacement(process.eternalID(), 3) == -ESTALE && process.execNotifications == 1,
		"successful exec preserves umask and a replay cannot repeat completion");
	checkCredentials(afterChange, "stale completion leaves intervening saved ID changes intact");
	closeHandle(process, thread, relative);
	// An open admitted before checkout may finish, but cannot publish its slot
	// after the exact exec commit has retired reserved predecessor entries.
	NativeGate gate; nativeGate = &gate; int pendingResult = 1;
	DevelopmentHandle pending{99, 88, 77}, sentinel = pending;
	std::thread opening([&] { pendingResult = process.developmentFilesystemOpen(thread, "data", DataAccess::Read, false, pending); });
	gate.wait(); process._lastExecAttempt = 4; process._activeExecAttempt = 4; process._execReplacementReady = true;
	int completion = process.completeExecReplacement(process.eternalID(), 4);
	gate.release(); opening.join();
	check(completion == 0 && pendingResult == -ESTALE && same(pending, sentinel) &&
		process.developmentFilesystemOpen(thread, "data", DataAccess::Read, false, relative) == 0,
		"successful exec prevents delayed predecessor handle publication and releases its reserved slot");
	checkCredentials(afterExec, "the next exact completion saves IDs despite delayed predecessor work");
	closeHandle(process, thread, relative); closeHandle(process, thread, kept);
	okay(process.detachDevelopmentFilesystem(), "exec filesystem detach");
	okay(authority.close(), "exec authority close");
}

void pathQueryAdmissionRefusals(const std::string& base) {
    Fixture fixture(base, "query-admission-refusals");
    fixture.file("data", "bytes"); fixture.symlink("link", "data");
    auto config = volume(); config.handleProfile = NativeHandleProfile::IdentityOnly;
    FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "query refusal authority");
    Task task(501, 504); Process process(&task.value); auto thread = process.addThread();
    okay(process.attachDevelopmentFilesystem(context(authority), 0022), "ordinary query fixture");
    std::string output = "unchanged"; const int closed = -1;
    check(process.readonlyFilesystemReadlink(thread, "/link", nullptr, 3, output) == -EOPNOTSUPP && output == "unchanged",
        "ordinary attachment cannot supply selected public readlink or alter output");
    check(process.readonlyFilesystemReadlink(thread, "/link", &closed, 0, output) == -EOPNOTSUPP && output == "unchanged" &&
        process.readonlyFilesystemReadlink(thread, "link", &closed, 3, output) == -EBADF,
        "absolute zero-count link query omits unused anchor while relative query captures it");
    check(process.readonlyFilesystemReadlink(thread, "/link", nullptr, 4097, output) == -EINVAL && output == "unchanged" &&
        process.readonlyFilesystemReadlink(thread, "", nullptr, 0, output) == -ENOENT &&
        process.readonlyFilesystemReadlink(thread, std::string("a\0b", 3), nullptr, 1, output) == -EINVAL,
        "new readlink count and text checks are bounded and keep output intact");
    check(process.readonlyFilesystemAccess(thread, "/data", &closed, R_OK, CredentialBasis::Effective, PathFinalSymlink::Follow) == -EOPNOTSUPP &&
        process.readonlyFilesystemAccess(thread, "data", &closed, R_OK, CredentialBasis::Real, PathFinalSymlink::Retain) == -EBADF,
        "ordinary access attachment never authorizes selected namespace or unrelated anchor");
    check(process.readonlyFilesystemAccess(thread, "/data", nullptr, 8, CredentialBasis::Real, PathFinalSymlink::Follow) == -EINVAL &&
        process.readonlyFilesystemAccess(thread, "/data", nullptr, R_OK, static_cast<CredentialBasis>(99), PathFinalSymlink::Follow) == -EINVAL &&
        process.readonlyFilesystemAccess(thread, "/data", nullptr, R_OK, CredentialBasis::Real, PathFinalSymlink::Reject) == -EINVAL,
        "new access mode, basis and final-link contracts reject unknown values");
    process._dead = true;
    check(process.readonlyFilesystemReadlink(thread, "/link", nullptr, 3, output) == -ESRCH && output == "unchanged" &&
        process.readonlyFilesystemAccess(thread, "/data", nullptr, F_OK, CredentialBasis::Real, PathFinalSymlink::Follow) == -ESRCH,
        "retired Process cannot publish either path query");
    process._dead = false; okay(process.detachDevelopmentFilesystem(), "detach query refusal fixture");
}

void typedReadonly(const std::string& base, const std::string& generationPath, const std::string& identifier,
	NativeHandleProfile profile) {
	Fixture fixture(base, "process-published-readonly");
	FD generation(open(generationPath.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
	require(generation.fd() >= 0, "actual publisher directory");
	PublishedGeneration image; okay(PublishedGeneration::readDevelopmentAt(generation.fd(), identifier, image), "typed publisher input");
	FilesystemAuthority authority; auto config = volume(true); config.handleProfile = profile;
	okay(FilesystemAuthority::seedDevelopmentGeneration(image, fixture.stage.fd(), fixture.store.fd(), config.volume,
		profile, {}, authority), "typed generation authority");
	Task task(124, 457); Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "typed generation Process attachment");
	DevelopmentHandle handle;
	check(process.developmentFilesystemOpen(thread, "/bin/tool", DataAccess::Read, false, handle) == 0 &&
		readHandle(process, thread, handle) == "fixed installed executable bytes\n",
		"actual published generation supplies data through Process-owned authority");
	DevelopmentHandle sentinel{9, 9, 9}, prior = sentinel;
	check(process.developmentFilesystemOpen(thread, "/bin/tool", DataAccess::Write, false, sentinel) == -EROFS &&
		process.developmentFilesystemCreate(thread, "/bin/new", 0755, DataAccess::Write, false, sentinel) == -EROFS && same(sentinel, prior),
		"typed read-only generation refuses Process write-open and creation with unchanged output");
	check(process.developmentFilesystemPathChmod(thread, "/bin/tool", 0600, PathFinalSymlink::Follow) == -EROFS &&
		process.developmentFilesystemChmod(thread, handle, 0600) == -EROFS &&
		process.developmentFilesystemPathChown(thread, "/bin/tool", std::nullopt, 457, PathFinalSymlink::Follow) == -EROFS &&
		process.developmentFilesystemChown(thread, handle, std::nullopt, 457) == -EROFS &&
		process.developmentFilesystemPathTruncate(thread, "/bin/tool", 0, PathFinalSymlink::Follow) == -EROFS,
		"typed read-only generation refuses all new pathname and retained metadata mutations");
	check(process.developmentFilesystemMkdir(thread, "/bin/newdir", 0700) == -EROFS &&
		process.developmentFilesystemSymlink(thread, "tool", "/bin/newlink") == -EROFS &&
		process.developmentFilesystemLink(thread, "/bin/tool", nullptr, "/bin/alias", nullptr, PathFinalSymlink::Follow) == -EROFS &&
		process.developmentFilesystemRename(thread, "/bin/tool", nullptr, "/bin/renamed", nullptr) == -EROFS &&
		process.developmentFilesystemRemove(thread, "/bin/tool", false) == -EROFS,
		"typed read-only generation refuses every new namespace mutation");
	check(FilesystemAuthority::productionActivationStatus() == -EOPNOTSUPP,
		"Process development join cannot activate a production guest filesystem");
	closeHandle(process, thread, handle); okay(process.detachDevelopmentFilesystem(), "typed detach");
	okay(authority.close(), "typed authority close");
	check(image.revalidate() == 0, "typed generation input remains unchanged");
}
}

void imageAndAdmissionSequences(const std::string& base) {
	auto config = volume(); config.handleProfile = NativeHandleProfile::IdentityOnly;
	Fixture fixture(base, "image-admission-sequences");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "sequence authority");
	Task task; Process process(&task.value); process.nativeID = getpid(); auto thread = process.addThread();
	StartupFilesystem legacy({}, {}, {}, nullptr);
	FD directory(open("/proc/self", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	require(directory.fd() >= 0, "retain this fixture's own native process directory");
	uint32_t bound = 9, uid = 10, gid = 11;
	check(process.legacyHeldOwner(thread, legacy, directory.fd(), bound, uid, gid) == 0 &&
		!bound && !uid && !gid, "unselected legacy startup reports an explicit unbound tuple");
	bound = 9; uid = 10; gid = 11;
	check(process.legacyHeldOwner(nullptr, legacy, directory.fd(), bound, uid, gid) == -ESRCH &&
		bound == 9 && uid == 10 && gid == 11, "absent peer cannot publish ownership");
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "sequence development context");
	check(process.legacyHeldOwner(thread, legacy, directory.fd(), bound, uid, gid) == -EOPNOTSUPP &&
		bound == 9 && uid == 10 && gid == 11, "development attachment cannot answer legacy ownership");
	std::shared_ptr<const RetainedImageMemory> image;
	okay(RetainedImageMemoryFixture::capture(process, directory.fd(), image), "capture this fixture's unchanged address space");
	process._imageMemory = image;
	ProcessOperation before, after;
	okay(process._selectDevelopmentFilesystem(thread, nullptr, before), "admit operation before checkout epoch");
	check(process.operationImageSequence(before) == 0 && process.operationAdmissionSequence(before) == 0,
		"initial operation captures independent image and admission sequences");
	{
		std::unique_lock lock(process._rwlock);
		++process._lastExecAttempt;
		process._pendingExecAttempts.emplace(process._lastExecAttempt, nullptr);
	}
	check(process._filesystemPublicationStatusLocked(before) == -EBUSY,
		"pending checkout still blocks an already admitted operation");
	okay(process.cancelExecCheckout(process.eternalID(), 1), "cancel the exact issued attempt");
	RetainedImageMemoryFixture::InitialOwnerObservation observed;
	std::weak_ptr<const RetainedImageMemory> lifetime;
	check(RetainedImageMemoryFixture::observeInitialOwner(process, observed, lifetime) == 0 &&
		observed.binding.imageSequence == 0 && lifetime.lock() == image && process._lastExecAttempt == 1,
		"cancelled checkout preserves the same retained native memory owner and its image identity");
	check(process._filesystemPublicationStatusLocked(before) == -ESTALE,
		"cancellation does not revive an operation admitted before its issued-attempt epoch");
	okay(process._selectDevelopmentFilesystem(thread, nullptr, after), "admit operation after cancellation");
	check(process.operationImageSequence(after) == 0 && process.operationAdmissionSequence(after) == 1 &&
		process._filesystemPublicationStatusLocked(after) == 0,
		"a fresh development operation uses the unchanged image with the new admission epoch");
	check(process._readonlyFilesystemPublicationStatusLocked(after) == -EOPNOTSUPP,
		"sequence separation supplies no selected startup or exec-inheritance authority");
	before = {}; after = {}; process._imageMemory.reset(); image.reset();
	okay(process.detachDevelopmentFilesystem(), "sequence filesystem detach");
	okay(authority.close(), "sequence authority close");
}

int main(int argc, char** argv) {
	alarm(60);
	if (argc != 4) return 2;
	const size_t baseline = descriptors();
	try {
#if defined(PROCESS_FILESYSTEM_IMAGE_SEQUENCE_ONLY)
		imageAndAdmissionSequences(argv[1]);
#elif defined(PROCESS_FILESYSTEM_EXEC_STANDARDS_ONLY)
		auto config = volume(); config.handleProfile = NativeHandleProfile::IdentityOnly;
		execStandardDescriptorObservations(argv[1], config);
		execNativeNullObservations(argv[1], config);
#elif defined(PROCESS_FILESYSTEM_PATH_QUERIES_ONLY)
        pathQueryAdmissionRefusals(argv[1]);
#elif defined(PROCESS_FILESYSTEM_WRITABLE_STAT_ONLY)
		auto config = volume(); config.handleProfile = NativeHandleProfile::IdentityOnly;
		writableObservation(argv[1], config);
#else
		forkLifetime();
		pathNativePrerequisite(argv[1]);
		directoryProjectionControls();
		for (auto profile : {NativeHandleProfile::Export, NativeHandleProfile::IdentityOnly}) {
			auto config = volume(); config.handleProfile = profile;
			nativePathNamespace(argv[1], config);
			retainedCwdPublication(argv[1], config);
			directoryAdmissionAndPaths(argv[1], config);
			immutableDirectoryMetadata(argv[1], config);
			retainedDirectoryCwdAndRetirement(argv[1], config);
			regularNonblockingCompatibility(argv[1], config);
			readonlyTransportRefusals(argv[1], config);
			readonlyClassification(argv[1], config);
			execStandardDescriptorObservations(argv[1], config);
			execNativeNullObservations(argv[1], config);
			readonlyPreparedPublication(argv[1], config);
			readonlyLeaseEntryRetirement(argv[1], config);
			nativePipePublicationAndRetirement(argv[1], config);
			ordinary(argv[1], config); writableObservation(argv[1], config); pathnameOperations(argv[1], config); pairedAnchorAdmission(argv[1], config);
			truncateDescriptions(argv[1], config); limitsAndIsolation(argv[1], config); coherentRetry(argv[1], config);
			publicationAndFailures(argv[1], config); retainedThreadLifetime(argv[1], config);
			for (auto directory : {ForkDirectory::Unbound, ForkDirectory::Process, ForkDirectory::Caller})
				preparedFork(argv[1], config, directory);
			forkRefusalAndCancellation(argv[1], config); successfulExecFilesystem(argv[1], config);
			typedReadonly(argv[1], argv[2], argv[3], profile);
		}
        pathQueryAdmissionRefusals(argv[1]);
        imageAndAdmissionSequences(argv[1]);
#endif
	} catch (const std::exception& error) {
		std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1;
	}
	check(lockedAllocations == 0, "no C++ allocation runs with task credential lock held");
	check(lockedNativeCalls == 0, "real native identity operations run outside Process and task locks");
	check(lockedReleases == 0, "native descriptor and task retirement happen after native locks release");
	check(lockedWaits == 0, "task waits occur without holding Process or task locks");
	check(descriptors() == baseline, "all managed and fixture native descriptors return to baseline");
	return finish("process_filesystem");
}
