#include <darlingserver/process.hpp>
#include <darlingserver/image-generation.hpp>
#include <darlingserver/recorded-stat-projection.hpp>
#include <darlingserver/recorded-dirent.h>
#include <sys/syscall.h>
#include "filesystem_path_support.hpp"
#include "filesystem_mount_support.hpp"
#include "retained-image-memory-fixture.hpp"
#include <condition_variable>
#include <chrono>
#include <limits>
#include <csignal>
#include <dirent.h>
#include <sys/mman.h>
#include <system_error>
#include <thread>

using namespace DarlingServer;
using namespace ComponentTest;
#include PROCESS_NATIVE_WORK_STATUS
#ifdef PROCESS_READONLY_SELECTION
namespace DarlingServer {
using namespace Filesystem;
#include PROCESS_READONLY_SELECTION
}
#endif
thread_local unsigned processLockDepth, threadLockDepth, credentialLockDepth;
std::atomic<unsigned> lockedAllocations{0}, lockedNativeCalls{0}, lockedReleases{0}, lockedWaits{0};
static thread_local int failAllocationCountdown = -1;
static thread_local bool allocationFailureObserved;
__attribute__((noinline)) void* operator new(std::size_t size) {
	if (credentialLockDepth) ++lockedAllocations;
	if (failAllocationCountdown >= 0 && failAllocationCountdown-- == 0) { allocationFailureObserved = true; throw std::bad_alloc(); }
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
void dtape_task_retain(dtape_task_t* task) {
	__atomic_add_fetch(&task->references, 1, __ATOMIC_RELAXED);
	{ std::lock_guard lock(taskMutex); selectedTask = task; }
	taskChanged.notify_all();
}
void dtape_task_release(dtape_task_t* task) {
	if (processLockDepth || threadLockDepth || credentialLockDepth) ++lockedReleases;
	__atomic_sub_fetch(&task->references, 1, __ATOMIC_RELAXED);
}
extern "C" void dtape_sq_task_tokens_changed(dtape_task_t* task) { ++task->notifications; }

// This component has no monitor-owning Server. Fork lease transport remains
// refused here; the Process filesystem fixture links the actual helper.
int Process::_inheritReadonlyFilesystemLease(const std::shared_ptr<Filesystem::ReadonlyDescriptorLease>&,
	std::shared_ptr<Filesystem::ReadonlyDescriptorLease>&) {
	return -EOPNOTSUPP;
}

extern "C" bool __real_dtape_task_try_lock_credentials(dtape_task_t*);
extern "C" bool __wrap_dtape_task_try_lock_credentials(dtape_task_t* task) {
	bool result = __real_dtape_task_try_lock_credentials(task);
	if (result) ++credentialLockDepth;
	return result;
}
extern "C" void __real_dtape_task_unlock_credentials(dtape_task_t*);
extern "C" void __wrap_dtape_task_unlock_credentials(dtape_task_t* task) {
	--credentialLockDepth;
	__real_dtape_task_unlock_credentials(task);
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


// Link-time test controls. Positive shortened transfers always forward a real
// native syscall; injected errno/zero results are separately identified below.
static std::atomic<NativeGate*> writeGate{nullptr}, readGate{nullptr};
static std::atomic<NativeGate*> deliveredGate{nullptr};
static std::atomic<int> memoryDescriptor{-1}, deliveryError{0};
static std::atomic<bool> zeroDelivery{false}, failAllocationAfterDelivery{false};
static std::atomic<unsigned> deliveryCalls{0}, allocationFreeCompletions{0};
static std::atomic<unsigned> nativeAppendFlags{0};
static thread_local ssize_t writeCap = -1, readCap = -1;
static thread_local int writeError, writeInterruptions, readError;
static thread_local bool zeroWrite, allocateAfterWrite;
static thread_local unsigned writeCalls, forwardedWrites, readCalls;
extern "C" ssize_t __real_pwrite(int, const void*, size_t, off_t);
extern "C" ssize_t __wrap_pwrite(int descriptor, const void* data, size_t size, off_t offset) {
	if (processLockDepth || threadLockDepth || credentialLockDepth) ++lockedNativeCalls;
	if (descriptor == memoryDescriptor) {
		++deliveryCalls;
		if (int error = deliveryError.exchange(0)) { errno = error; return -1; }
		if (zeroDelivery.exchange(false)) return 0;
		ssize_t result = __real_pwrite(descriptor, data, size, offset);
		if (result > 0) {
			if (auto gate = deliveredGate.exchange(nullptr)) gate->enter();
			if (failAllocationAfterDelivery.exchange(false)) failAllocationCountdown = 0;
		}
		return result;
	}
	++writeCalls;
	if (fcntl(descriptor, F_GETFL) & O_APPEND) ++nativeAppendFlags;
	if (auto gate = writeGate.exchange(nullptr)) gate->enter();
	if (writeInterruptions > 0) { --writeInterruptions; errno = EINTR; return -1; }
	if (writeError) { errno = writeError; return -1; }
	if (zeroWrite) return 0;
	if (writeCap >= 0) size = std::min(size, static_cast<size_t>(writeCap));
	++forwardedWrites;
	ssize_t result = __real_pwrite(descriptor, data, size, offset);
	if (result > 0 && allocateAfterWrite) { allocateAfterWrite = false; failAllocationCountdown = 0; }
	return result;
}
extern "C" ssize_t __real_pread(int, void*, size_t, off_t);
extern "C" ssize_t __wrap_pread(int descriptor, void* data, size_t size, off_t offset) {
	if (processLockDepth || threadLockDepth || credentialLockDepth) ++lockedNativeCalls;
	++readCalls;
	if (auto gate = readGate.exchange(nullptr)) gate->enter();
	if (readError) { errno = readError; return -1; }
	if (readCap >= 0) size = std::min(size, static_cast<size_t>(readCap));
	return __real_pread(descriptor, data, size, offset);
}

// Explicit scheduler seam for this component target. The actual microthread
// scheduler/retired-stack owner is covered separately by blocking_offload and
// the opt-in full Server fixture; this test still executes the production
// read closure and its mutex transaction entirely on one native worker.
static bool abandonDeliveryCaller;
static int blockingAdmissionError = -1;
static std::function<void()> abandonedDeliveryWork;
static std::atomic<unsigned> blockingWorkerStarts{0};
struct DeliveryCallerAbandoned {};
void Thread::checkBlockingSubmission() {
	if (blockingAdmissionError >= 0) throw std::system_error(blockingAdmissionError, std::generic_category());
}
BlockingCompletion Thread::runBlocking(std::function<void()> work) {
	checkBlockingSubmission();
	if (abandonDeliveryCaller) {
		abandonedDeliveryWork = std::move(work);
		throw DeliveryCallerAbandoned{};
	}
	std::exception_ptr failure;
	std::thread worker([&] {
		++blockingWorkerStarts;
		try { work(); } catch (...) { failure = std::current_exception(); }
		if (failAllocationCountdown == 0 && !allocationFailureObserved) ++allocationFreeCompletions;
		failAllocationCountdown = -1;
	});
	worker.join();
	if (failure) std::rethrow_exception(failure);
	return BlockingCompletion(std::move(work));
}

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
	~Task() { pthread_mutex_destroy(&value.xnu_task.lock); }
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


OpenDescriptionStatus description(Process& process, const std::shared_ptr<Thread>& thread, const DevelopmentHandle& handle) {
	OpenDescriptionStatus result;
	okay(process.developmentFilesystemDescriptionStatus(thread, handle, result), "description status");
	return result;
}
OpenDescriptionStatus preparedStatus(Process::PreparedDescriptionControl& prepared) {
	OpenDescriptionStatus result;
	okay(prepared.status(result), "prepared description status");
	return result;
}
uint64_t seek(Process& process, const std::shared_ptr<Thread>& thread, const DevelopmentHandle& handle,
	int64_t offset, SeekOrigin origin = SeekOrigin::Begin) {
	uint64_t result = UINT64_MAX;
	okay(process.developmentFilesystemSeek(thread, handle, offset, origin, result), "description seek");
	return result;
}
bool confirmed(const CountedWriteOutcome& result, size_t count, uint64_t start) {
	return result.error == 0 && result.transferred == count && result.startOffset == start && result.offsetSelected &&
		result.nativeAttempted && result.publication == WritePublication::Confirmed && result.authorityState == ComponentState::ActiveDevelopment;
}
template<class Left, class Right> void together(Left left, Right right) {
	std::mutex mutex; std::condition_variable changed; unsigned ready = 0; bool start = false;
	auto run = [&](auto function) {
		{ std::unique_lock lock(mutex); ++ready; changed.notify_all(); changed.wait(lock, [&] { return start; }); }
		function();
	};
	std::thread a([&] { run(left); }), b([&] { run(right); });
	{ std::unique_lock lock(mutex); changed.wait(lock, [&] { return ready == 2; }); start = true; changed.notify_all(); }
	a.join(); b.join();
}

void mountedDescriptions(const std::string& base) {
	Fixture lower(base, "mounted-lower"), data(base, "mounted-data");
	lower.dir("data"); lower.file("same", "immutable");
	FilesystemAuthority root, writable;
	okay(lower.admit(root, {}, volume(true)), "admit descriptor lower");
	okay(root.bindReadonlyGuestDevice(41004), "descriptor lower device");
	okay(admitWritable(data, writable, 0xb2), "admit descriptor data volume");
	{
		PathContext initial = context(root), mounted, cwd;
		RecordedReference covered, directory;
		okay(root.lookup(initial.root(), "data", credentials(), covered), "descriptor mount point");
		okay(initial.withWritableMount(covered, writable, mounted), "mount descriptor data volume");
		okay(writable.root(directory), "descriptor data directory");
		okay(mounted.withCurrentDirectory(directory, credentials(), cwd), "select mounted cwd");
		Task task; Process process(&task.value); auto thread = process.addThread();
		okay(process.attachDevelopmentFilesystem(cwd, 0022), "attach with mounted cwd");
		DevelopmentHandle file, anchor, alias, reopened;
		okay(process.developmentFilesystemOpenDirectory(thread, ".", false, anchor), "mounted directory handle");
		okay(process.developmentFilesystemCreate(thread, "same", 0644, DataAccess::ReadWrite, false, file),
			"create through mounted cwd");
		okay(process.developmentFilesystemDuplicate(thread, file, alias), "duplicate mounted handle");
		check(confirmed(process.developmentFilesystemWriteSequential(thread, alias, bytes("test")), 4, 0) &&
			description(process, thread, file).offset == 4, "mounted creation binds the shared writable description");
		okay(process.developmentFilesystemChdir(thread, "/"), "return to immutable cwd");
		okay(process.developmentFilesystemRename(thread, "same", &anchor, "/data/renamed", nullptr), "rename by mounted dirfd");
		okay(process.developmentFilesystemWrite(thread, file, 0, bytes("b")), "positional mounted write");
		okay(process.developmentFilesystemTruncate(thread, alias, 3), "truncate mounted alias");
		okay(process.developmentFilesystemChmod(thread, alias, 0600), "chmod mounted alias");
		RecordedStatus before{};
		okay(process.developmentFilesystemStatus(thread, file, before), "mounted owner before chown");
		check(before.metadata.uid == 101 && before.metadata.gid == 42, "mounted file inherits the writable parent group");
		check(process.developmentFilesystemChown(thread, alias, 0, 0) == -EPERM, "mounted handle preserves owner checks");
		okay(process.developmentFilesystemChown(thread, alias, std::nullopt, 201), "chgrp mounted alias");
		okay(process.developmentFilesystemSyncFile(thread, file), "sync mounted file");
		okay(process.developmentFilesystemOpen(thread, "renamed", DataAccess::Read, false, reopened, &anchor),
			"open renamed file through mounted dirfd");
		std::vector<uint8_t> output;
		okay(process.developmentFilesystemReadSequential(thread, reopened, 8, output), "sequential mounted read");
		check(output == bytes("bes") && readHandle(process, thread, alias) == "bes" &&
			nativeRead(lower.root.fd(), "same") == "immutable", "open handles stay on the mounted volume after rename and chdir");
		darling_recorded_path_stat byPath{}, byHandle{};
		okay(process.developmentFilesystemStat(thread, alias, byHandle), "mounted descriptor stat");
		okay(process.developmentFilesystemPathStat(thread, "/data/renamed", PathFinalSymlink::Follow, byPath), "mounted pathname stat");
		check(byHandle.fields.device == INT32_MAX - 0xb2 && byHandle.fields.device == byPath.fields.device &&
			byHandle.fields.inode == byPath.fields.inode && byHandle.fields.uid == 101 && byHandle.fields.gid == 201 &&
			byHandle.fields.permissions == 0600 && byPath.fields.uid == 101 && byPath.fields.gid == 201 &&
			byPath.fields.permissions == 0600, "mounted descriptor and path agree on device, file number and owner");
		for (const auto& handle : {reopened, alias, file, anchor}) closeHandle(process, thread, handle);
		okay(process.detachDevelopmentFilesystem(), "detach mounted context");
	}
	okay(writable.close(), "close mounted data"); okay(root.close(), "close mounted lower");
}

void descriptionSemantics(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "description-semantics"); fixture.file("file", "abcdefgh"); fixture.alias("file", "alias");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "description authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "description attachment");
	DevelopmentHandle first, duplicate, independent, directory;
	okay(process.developmentFilesystemOpen(thread, "file", DataAccess::ReadWrite, true, first), "first regular description");
	okay(process.developmentFilesystemDuplicate(thread, first, duplicate), "duplicate regular description");
	okay(process.developmentFilesystemOpen(thread, "alias", DataAccess::ReadWrite, false, independent), "independent alias description");
	check(description(process, thread, first).offset == 0 && description(process, thread, first).access == DataAccess::ReadWrite,
		"new regular open starts at zero with its admitted immutable access");
	std::vector<uint8_t> output;
	okay(process.developmentFilesystemReadSequential(thread, first, 2, output), "first sequential read"); bool firstBytes = output == bytes("ab");
	okay(process.developmentFilesystemReadSequential(thread, duplicate, 2, output), "duplicate sequential read");
	check(firstBytes && output == bytes("cd") && description(process, thread, first).offset == 4,
		"duplicate sequential reads consume one shared cursor");
	okay(process.developmentFilesystemReadSequential(thread, independent, 1, output), "independent sequential read");
	check(output == bytes("a") && description(process, thread, independent).offset == 1,
		"a separate hardlink open owns an independent description cursor");
	okay(process.developmentFilesystemRead(thread, first, 6, 2, output), "legacy positional read");
	check(output == bytes("gh") && description(process, thread, duplicate).offset == 4,
		"positional read leaves the shared cursor unchanged");
	auto written = process.developmentFilesystemWriteCounted(thread, first, 1, bytes("XY"));
	check(confirmed(written, 2, 1) && written.requested == 2 && description(process, thread, duplicate).offset == 4 &&
		readHandle(process, thread, first) == "aXYdefgh", "counted positional write reports real bytes without moving the cursor");
	written = process.developmentFilesystemWriteSequential(thread, duplicate, bytes("++"));
	check(confirmed(written, 2, 4) && description(process, thread, first).offset == 6 && nativeRead(fixture.root.fd(), "file") == "aXYd++gh",
		"sequential write advances every duplicate by its actual transfer");
	check(seek(process, thread, first, -2, SeekOrigin::End) == 6 && seek(process, thread, duplicate, -3, SeekOrigin::Current) == 3 &&
		seek(process, thread, first, 1) == 1 && description(process, thread, duplicate).offset == 1,
		"begin current and end seeks update the shared cursor with signed deltas");
	okay(process.developmentFilesystemSetStatusFlags(thread, first, DescriptionFlags::Append), "set shared append");
	check(description(process, thread, duplicate).flags == DescriptionFlags::Append && description(process, thread, independent).flags == DescriptionFlags::None,
		"append status is shared by duplicates but separate across independent opens");
	check(process.developmentFilesystemSetStatusFlags(thread, duplicate, static_cast<DescriptionFlags>(2)) == -EINVAL &&
		description(process, thread, first).flags == DescriptionFlags::Append && description(process, thread, first).access == DataAccess::ReadWrite,
		"unsupported status bits refuse without changing flags or immutable access");
	bool firstFlag = false, duplicateFlag = true;
	okay(process.developmentFilesystemGetCloseOnExec(thread, first, firstFlag), "first entry flag");
	okay(process.developmentFilesystemGetCloseOnExec(thread, duplicate, duplicateFlag), "duplicate entry flag");
	check(firstFlag && !duplicateFlag, "duplicate starts with its own clear close-on-exec flag");
	okay(process.developmentFilesystemSetCloseOnExec(thread, duplicate, true), "set duplicate entry flag");
	okay(process.developmentFilesystemSetCloseOnExec(thread, first, false), "clear first entry flag");
	okay(process.developmentFilesystemGetCloseOnExec(thread, first, firstFlag), "changed first flag");
	okay(process.developmentFilesystemGetCloseOnExec(thread, duplicate, duplicateFlag), "changed duplicate flag");
	check(!firstFlag && duplicateFlag, "entry flag changes do not change a sibling descriptor flag");
	seek(process, thread, first, 0);
	written = process.developmentFilesystemWriteSequential(thread, first, bytes("Z"));
	check(confirmed(written, 1, 8) && description(process, thread, duplicate).offset == 9 && description(process, thread, independent).offset == 1,
		"append selects actual EOF and advances only its shared description");
	seek(process, thread, first, 3);
	written = process.developmentFilesystemWriteSequential(thread, first, {});
	check(written.error == 0 && written.transferred == 0 && !written.nativeAttempted && written.publication == WritePublication::NotAttempted &&
		description(process, thread, first).offset == 3 && nativeStat(fixture.root.fd(), "file").st_size == 9,
		"zero-length append performs no write and preserves the previous cursor");
	written = process.developmentFilesystemWriteCounted(thread, first, 0, bytes("Q"));
	okay(process.developmentFilesystemWrite(thread, duplicate, 2, bytes("R")), "legacy positional write under append");
	check(confirmed(written, 1, 0) && nativeRead(fixture.root.fd(), "file") == "QXRd++ghZ" && description(process, thread, first).offset == 3,
		"counted and legacy positional writes ignore virtual append without setting native O_APPEND");
	seek(process, thread, first, 0, SeekOrigin::End);
	okay(process.developmentFilesystemReadSequential(thread, duplicate, 9, output), "read EOF");
	check(output.empty() && description(process, thread, first).offset == 9, "EOF returns zero bytes without moving the cursor");
	okay(process.developmentFilesystemReadSequential(thread, first, 0, output), "zero-size read");
	check(output.empty() && description(process, thread, first).offset == 9, "zero-size sequential read preserves the cursor");
	okay(process.developmentFilesystemOpenDirectory(thread, "/", true, directory), "directory anchor");
	output = bytes("sentinel"); uint64_t position = 777; OpenDescriptionStatus prior{777, DataAccess::Write, DescriptionFlags::Append};
	check(process.developmentFilesystemReadSequential(thread, directory, 1, output) == -EBADF && output == bytes("sentinel") &&
		process.developmentFilesystemWriteSequential(thread, directory, bytes("x")).error == -EBADF &&
		process.developmentFilesystemSeek(thread, directory, 0, SeekOrigin::Begin, position) == -EBADF && position == 777 &&
		process.developmentFilesystemDescriptionStatus(thread, directory, prior) == -EBADF && prior.offset == 777,
		"directory anchors do not acquire regular-file cursor or data operations");
	okay(process.developmentFilesystemGetCloseOnExec(thread, directory, firstFlag), "directory entry flag");
	check(firstFlag, "directory anchors still retain their own entry flag");
	for (const auto& handle : {first, duplicate, independent, directory}) closeHandle(process, thread, handle);
	firstFlag = true;
	check(process.developmentFilesystemGetCloseOnExec(thread, first, firstFlag) == -EBADF && firstFlag &&
		process.developmentFilesystemSetCloseOnExec(thread, first, false) == -EBADF,
		"closed handle flag operations refuse without publishing output");
	okay(process.detachDevelopmentFilesystem(), "description detach"); okay(authority.close(), "description close");
}

void seekBounds(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "description-seek-bounds"); fixture.file("file", "small");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "seek authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "seek attachment");
	DevelopmentHandle handle; okay(process.developmentFilesystemOpen(thread, "file", DataAccess::ReadWrite, false, handle), "seek open");
	constexpr int64_t maximum = std::numeric_limits<int64_t>::max();
	check(seek(process, thread, handle, maximum) == static_cast<uint64_t>(maximum), "seek accepts the largest represented nonnegative offset");
	uint64_t output = 777; std::vector<uint8_t> data = bytes("sentinel");
	auto result = process.developmentFilesystemWriteSequential(thread, handle, bytes("x"));
	check(result.error == -EFBIG && result.transferred == 0 && !result.nativeAttempted && result.authorityState == ComponentState::ActiveDevelopment &&
		process.developmentFilesystemReadSequential(thread, handle, 1, data) == -EFBIG && data == bytes("sentinel"),
		"out-of-range transfer refuses before native I/O while authority stays active");
	check(process.developmentFilesystemSeek(thread, handle, 1, SeekOrigin::Current, output) == -EOVERFLOW && output == 777 &&
		process.developmentFilesystemSeek(thread, handle, std::numeric_limits<int64_t>::min(), SeekOrigin::Current, output) == -EINVAL &&
		process.developmentFilesystemSeek(thread, handle, -1, SeekOrigin::Begin, output) == -EINVAL &&
		process.developmentFilesystemSeek(thread, handle, 0, static_cast<SeekOrigin>(99), output) == -EINVAL &&
		description(process, thread, handle).offset == static_cast<uint64_t>(maximum),
		"overflow negative and unknown-origin seeks preserve cursor and result");
	okay(process.developmentFilesystemSetStatusFlags(thread, handle, DescriptionFlags::Append), "append at large cursor");
	result = process.developmentFilesystemWriteSequential(thread, handle, bytes("!"));
	check(confirmed(result, 1, 5) && description(process, thread, handle).offset == 6,
		"append ignores a large prior cursor and validates the selected EOF range");
	okay(process.developmentFilesystemSetStatusFlags(thread, handle, DescriptionFlags::None), "clear append before sparse write");
	check(seek(process, thread, handle, 10) == 10 && nativeStat(fixture.root.fd(), "file").st_size == 6,
		"seeking past EOF alone does not enlarge native data");
	result = process.developmentFilesystemWriteSequential(thread, handle, bytes("?"));
	const std::string expected = std::string("small!") + std::string(4, '\0') + "?";
	check(confirmed(result, 1, 10) && nativeRead(fixture.root.fd(), "file") == expected,
		"write after a distant seek creates the expected zero-filled gap");
	seek(process, thread, handle, 0);
	okay(process.developmentFilesystemReadSequential(thread, handle, 20, data), "read sparse result");
	check(data == bytes(expected) && description(process, thread, handle).offset == 11,
		"short EOF read advances by returned bytes including the sparse gap");
	DevelopmentHandle readOnly, writeOnly;
	okay(process.developmentFilesystemOpen(thread, "file", DataAccess::Read, false, readOnly), "read-only grant");
	okay(process.developmentFilesystemOpen(thread, "file", DataAccess::Write, false, writeOnly), "write-only grant");
	data = bytes("sentinel"); result = process.developmentFilesystemWriteSequential(thread, readOnly, bytes("x"));
	check(result.error == -EBADF && result.transferred == 0 && !result.nativeAttempted &&
		process.developmentFilesystemReadSequential(thread, writeOnly, 1, data) == -EBADF && data == bytes("sentinel") &&
		description(process, thread, readOnly).offset == 0 && description(process, thread, writeOnly).offset == 0,
		"read and write access remain the admitted grant and failed I/O preserves offsets");
	check(seek(process, thread, writeOnly, 3) == 3, "a write-only regular grant can seek");
	for (const auto& value : {handle, readOnly, writeOnly}) closeHandle(process, thread, value);
	okay(process.detachDevelopmentFilesystem(), "seek detach"); okay(authority.close(), "seek close");
}

void shortTransfers(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "description-short-transfers"); fixture.file("file", "ORIGINAL", metadata(Kind::Regular, 101, 201, 06755));
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "short authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "short attachment");
	DevelopmentHandle handle; okay(process.developmentFilesystemOpen(thread, "file", DataAccess::ReadWrite, false, handle), "short open");
	writeCalls = forwardedWrites = 0; writeCap = 2;
	auto result = process.developmentFilesystemWriteSequential(thread, handle, bytes("abcdef"));
	writeCap = -1;
	check(confirmed(result, 2, 0) && result.requested == 6 && writeCalls == 1 && forwardedWrites == 1 &&
		nativeRead(fixture.root.fd(), "file") == "abIGINAL" && description(process, thread, handle).offset == 2,
		"a real shortened native pwrite returns partial progress without writing its remainder");
	RecordedStatus recorded; okay(process.developmentFilesystemStatus(thread, handle, recorded), "short revision");
	check(recorded.metadata.contentRevision == 2 && recorded.metadata.mode == 0755,
		"a committed partial write increments one revision and applies existing set-ID clearing");
	writeCap = 1; result = process.developmentFilesystemWriteCounted(thread, handle, 4, bytes("KLM")); writeCap = -1;
	check(confirmed(result, 1, 4) && result.requested == 3 && nativeRead(fixture.root.fd(), "file") == "abIGKNAL" &&
		description(process, thread, handle).offset == 2, "a real partial positional write reports progress while preserving the cursor");
	writeCap = 2; writeCalls = forwardedWrites = 0;
	int legacy = process.developmentFilesystemWrite(thread, handle, 0, bytes("12345")); writeCap = -1;
	check(legacy == 0 && writeCalls == 3 && forwardedWrites == 3 && nativeRead(fixture.root.fd(), "file") == "12345NAL" &&
		description(process, thread, handle).offset == 2, "legacy all-or-error write still completes its buffer and leaves cursor unchanged");
	std::vector<uint8_t> data; readCap = 2;
	int readResult = process.developmentFilesystemReadSequential(thread, handle, 6, data); readCap = -1;
	check(readResult == 0 && data == bytes("34") && description(process, thread, handle).offset == 4,
		"a real shortened native pread advances by the returned count");
	seek(process, thread, handle, 0); writeInterruptions = 1; writeCap = 1; writeCalls = forwardedWrites = 0;
	result = process.developmentFilesystemWriteSequential(thread, handle, bytes("ZQ")); writeCap = -1;
	check(confirmed(result, 1, 0) && writeCalls == 2 && forwardedWrites == 1 && nativeRead(fixture.root.fd(), "file") == "Z2345NAL" &&
		description(process, thread, handle).offset == 1, "no-progress EINTR control retries then preserves the first real positive short result");
	okay(process.developmentFilesystemStatus(thread, handle, recorded), "before empty write revision");
	const auto before = recorded.metadata.contentRevision; writeCalls = 0;
	result = process.developmentFilesystemWriteSequential(thread, handle, {});
	okay(process.developmentFilesystemStatus(thread, handle, recorded), "after empty write revision");
	check(result.error == 0 && result.transferred == 0 && !result.nativeAttempted && writeCalls == 0 &&
		recorded.metadata.contentRevision == before && description(process, thread, handle).offset == 1,
		"empty write performs no native mutation revision or cursor change");
	const auto input = bytes("bad"); allocationFailureObserved = false; failAllocationCountdown = 0;
	result = process.developmentFilesystemWriteSequential(thread, handle, input); failAllocationCountdown = -1;
	check(result.error == -ENOMEM && allocationFailureObserved && !result.nativeAttempted && result.transferred == 0 &&
		result.authorityState == ComponentState::ActiveDevelopment && description(process, thread, handle).offset == 1 &&
		nativeRead(fixture.root.fd(), "file") == "Z2345NAL", "record preparation allocation refusal preserves active authority data and cursor");
	closeHandle(process, thread, handle); okay(process.detachDevelopmentFilesystem(), "short detach"); okay(authority.close(), "short close");
}

// These controls read real native source bytes but inject accepted counts.
// They exercise cursor accounting only, not guest-memory delivery or RPC.
void preparedReads(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "prepared-read-counts"); fixture.file("file", "abcdefghijklmnop");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "prepared read authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "prepared read attachment");
	DevelopmentHandle handle, duplicate, independent;
	okay(process.developmentFilesystemOpen(thread, "file", DataAccess::Read, false, handle), "prepared read open");
	okay(process.developmentFilesystemDuplicate(thread, handle, duplicate), "prepared read duplicate");
	okay(process.developmentFilesystemOpen(thread, "file", DataAccess::Read, false, independent), "prepared independent open");
	std::vector<uint8_t> output;
	readCalls = 0;
	okay(process.withPreparedDescription(thread, handle, [&](auto& prepared) {
		check(prepared.acceptRead(0) == -EINVAL && preparedStatus(prepared).offset == 0,
			"acceptance without a prepared read refuses without changing the cursor");
		okay(prepared.prepareRead(4, output), "prepare actual source prefix");
		check(output == bytes("abcd") && readCalls == 1 && preparedStatus(prepared).offset == 0,
			"real source pread stages bytes while the prepared cursor stays unchanged");
		std::vector<uint8_t> untouched = bytes("sentinel"); uint64_t offset = 71;
		check(prepared.prepareRead(1, untouched) == -EBUSY && untouched == bytes("sentinel") && readCalls == 1,
			"a second preparation refuses before native I/O and preserves its output");
		check(prepared.seek(7, SeekOrigin::Begin, offset) == -EBUSY && offset == 71 &&
			prepared.setFlags(DescriptionFlags::Append) == -EBUSY && preparedStatus(prepared).flags == DescriptionFlags::None,
			"pending read refuses seek and flag mixing without changing staged state");
		check(prepared.acceptRead(5) == -EINVAL && preparedStatus(prepared).offset == 0,
			"an injected count beyond available source bytes leaves the pending read recoverable");
		okay(prepared.acceptRead(2), "accept injected partial count");
		check(preparedStatus(prepared).offset == 2 && prepared.acceptRead(1) == -EINVAL && preparedStatus(prepared).offset == 2,
			"a valid injected prefix stages its exact count once and refuses double acceptance");
		check(prepared.prepareRead(1, untouched) == -EBUSY && prepared.seek(7, SeekOrigin::Begin, offset) == -EBUSY &&
			prepared.setFlags(DescriptionFlags::Append) == -EBUSY && untouched == bytes("sentinel") && offset == 71 && readCalls == 1,
			"an accepted read still excludes further reads seek and flag mutations");
		prepared.commit();
	}), "partial prepared read control");
	check(description(process, thread, duplicate).offset == 2 && description(process, thread, independent).offset == 0,
		"committed injected partial progress updates the alias cursor while an independent open stays unchanged");
	okay(process.withPreparedDescription(thread, duplicate, [&](auto& prepared) {
		okay(prepared.prepareRead(3, output), "prepare alias remainder");
		check(output == bytes("cde"), "alias source begins at the first unaccepted byte of the previous read");
		okay(prepared.acceptRead(output.size()), "accept injected full count"); prepared.commit();
	}), "full prepared read control");
	check(description(process, thread, handle).offset == 5, "full accepted source count advances the shared cursor by exactly three bytes");
	okay(process.withPreparedDescription(thread, handle, [&](auto& prepared) {
		okay(prepared.prepareRead(4, output), "prepare zero-progress source");
		okay(prepared.acceptRead(0), "accept injected zero count"); prepared.commit();
	}), "zero-progress prepared read control");
	check(output == bytes("fghi") && description(process, thread, duplicate).offset == 5,
		"zero accepted progress preserves the cursor despite a nonempty real source read");
	for (int action : {0, 1, 2}) {
		okay(process.withPreparedDescription(thread, handle, [&](auto& prepared) {
			okay(prepared.prepareRead(3, output), "prepare abandoned source");
			if (action == 1) okay(prepared.acceptRead(2), "accept count before abandonment");
			if (action == 2) prepared.commit();
		}), "unpublished prepared read control");
		check(output == bytes("fgh") && description(process, thread, duplicate).offset == 5,
			action == 0 ? "abandoning prepared source bytes preserves the shared cursor" : action == 1 ?
			"abandoning an accepted but uncommitted count preserves the shared cursor" :
			"committing without acceptance preserves the shared cursor");
	}
	readCalls = 0;
	okay(process.withPreparedDescription(thread, duplicate, [&](auto& prepared) {
		readCap = 2; int result = prepared.prepareRead(6, output); readCap = -1;
		okay(result, "prepare actual shortened native source");
		check(output == bytes("fg") && readCalls == 1 && prepared.acceptRead(3) == -EINVAL && preparedStatus(prepared).offset == 5,
			"real shortened pread bounds acceptance by available bytes rather than requested size");
		okay(prepared.acceptRead(2), "accept shortened native source"); prepared.commit();
	}), "short-source prepared read control");
	check(description(process, thread, handle).offset == 7, "short source advances the shared cursor only by its accepted native prefix");
	for (bool eof : {false, true}) {
		const uint64_t initial = eof ? 16 : 4;
		seek(process, thread, handle, initial);
		okay(process.withPreparedDescription(thread, handle, [&](auto& prepared) {
			okay(prepared.prepareRead(eof ? 4 : 0, output), "prepare empty native result");
			check(output.empty() && prepared.acceptRead(1) == -EINVAL && preparedStatus(prepared).offset == initial,
				eof ? "native EOF supplies no acceptable positive count" : "zero requested bytes supply no acceptable positive count");
			okay(prepared.acceptRead(0), "accept empty result"); prepared.commit();
		}), "empty prepared read control");
		check(description(process, thread, duplicate).offset == initial,
			eof ? "accepted EOF preserves the shared cursor" : "accepted zero-length source preserves the shared cursor");
	}
	seek(process, thread, handle, 4);
	okay(process.withPreparedDescription(thread, handle, [&](auto& prepared) {
		output = bytes("sentinel"); readError = EIO;
		int result = prepared.prepareRead(3, output); readError = 0;
		check(result == -EIO && output == bytes("sentinel") && prepared.acceptRead(0) == -EINVAL && preparedStatus(prepared).offset == 4,
			"injected source errno publishes no bytes count or cursor change");
		okay(prepared.prepareRead(3, output), "prepare after source refusal");
		check(output == bytes("efg"), "source refusal leaves the operation available for a later real preparation");
		okay(prepared.acceptRead(1), "accept source retry prefix"); prepared.commit();
	}), "source-refusal prepared read control");
	check(description(process, thread, duplicate).offset == 5, "a later successful source preparation commits only its accepted count");
	for (bool flagsFirst : {false, true}) {
		okay(process.withPreparedDescription(thread, handle, [&](auto& prepared) {
			uint64_t offset = 71;
			if (flagsFirst) okay(prepared.setFlags(DescriptionFlags::None), "stage flags before read refusal");
			else okay(prepared.seek(2, SeekOrigin::Begin, offset), "stage seek before read refusal");
			output = bytes("sentinel"); const auto before = readCalls;
			check(prepared.prepareRead(1, output) == -EBUSY && output == bytes("sentinel") && readCalls == before,
				flagsFirst ? "staged flags exclude later read preparation before native I/O" :
				"staged seek excludes later read preparation before native I/O");
			if (flagsFirst) okay(prepared.seek(3, SeekOrigin::Begin, offset), "combine flags with seek");
			else okay(prepared.setFlags(DescriptionFlags::Append), "combine seek with flags");
			prepared.commit();
		}), "nonread mutation mixing control");
		const auto state = description(process, thread, duplicate);
		check(state.offset == (flagsFirst ? 3 : 2) && state.flags == (flagsFirst ? DescriptionFlags::None : DescriptionFlags::Append),
			"existing seek and flag combinations still commit without a staged read");
	}
	okay(process.withPreparedDescription(thread, handle, [&](auto& prepared) {
		uint64_t offset = 71;
		check(prepared.seek(-1, SeekOrigin::Begin, offset) == -EINVAL && offset == 71 &&
			prepared.setFlags(static_cast<DescriptionFlags>(2)) == -EINVAL,
			"invalid nonread mutations preserve their output and leave no staged mutation");
		okay(prepared.prepareRead(2, output), "prepare after invalid nonread mutation");
		okay(prepared.acceptRead(2), "accept after invalid nonread mutation"); prepared.commit();
	}), "invalid mutation recovery control");
	check(output == bytes("de") && description(process, thread, duplicate).offset == 5,
		"read preparation remains usable after refused seek and flag values");
	for (const auto& current : {handle, duplicate, independent}) closeHandle(process, thread, current);
	okay(process.detachDevelopmentFilesystem(), "prepared read detach"); okay(authority.close(), "prepared read close");
}

void preparedReadConcurrency(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "prepared-read-concurrency"); std::string all(128, '\0');
	for (size_t index = 0; index < all.size(); ++index) all[index] = static_cast<char>(index);
	fixture.file("file", all);
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "prepared concurrent authority");
	Task task; Process process(&task.value); auto firstThread = process.addThread(), secondThread = process.addThread(2, 12);
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "prepared concurrent attachment");
	DevelopmentHandle first, duplicate, independent;
	okay(process.developmentFilesystemOpen(firstThread, "file", DataAccess::Read, false, first), "prepared concurrent open");
	okay(process.developmentFilesystemDuplicate(firstThread, first, duplicate), "prepared concurrent duplicate");
	okay(process.developmentFilesystemOpen(firstThread, "file", DataAccess::Read, false, independent), "prepared concurrent independent");
	NativeGate pending; std::vector<uint8_t> firstBytes, secondBytes;
	int firstResult = 99, firstPrepare = 99, firstAccept = 99, secondResult = 99, secondPrepare = 99, secondAccept = 99;
	std::thread held([&] {
		firstResult = process.withPreparedDescription(firstThread, first, [&](auto& prepared) {
			firstPrepare = prepared.prepareRead(6, firstBytes); pending.enter();
			if (!firstPrepare) { firstAccept = prepared.acceptRead(2); if (!firstAccept) prepared.commit(); }
		});
	});
	pending.wait();
	bool aliasAvailable = true, independentAvailable = false;
	const int aliasLock = process.tryDescriptionLock(secondThread, duplicate, aliasAvailable);
	const int independentLock = process.tryDescriptionLock(secondThread, independent, independentAvailable);
	std::thread sibling([&] {
		secondResult = process.withPreparedDescription(secondThread, duplicate, [&](auto& prepared) {
			secondPrepare = prepared.prepareRead(3, secondBytes);
			if (!secondPrepare) { secondAccept = prepared.acceptRead(secondBytes.size()); if (!secondAccept) prepared.commit(); }
		});
	});
	pending.release(); held.join(); sibling.join();
	check(aliasLock == 0 && !aliasAvailable && independentLock == 0 && independentAvailable,
		"pending source read retains the shared alias lock while an independent description remains available");
	check(firstResult == 0 && firstPrepare == 0 && firstAccept == 0 && secondResult == 0 && secondPrepare == 0 && secondAccept == 0 &&
		firstBytes == bytes(all.substr(0, 6)) && secondBytes == bytes(all.substr(2, 3)) && description(process, firstThread, first).offset == 5,
		"a concurrent alias starts after the exact injected partial count is committed");
	seek(process, firstThread, first, 0);
	std::vector<uint8_t> left, right; left.reserve(64); right.reserve(64); bool leftOkay = true, rightOkay = true;
	auto consume = [&](const std::shared_ptr<Thread>& thread, const DevelopmentHandle& handle, std::vector<uint8_t>& output, bool& success) {
		for (unsigned index = 0; index < 64; ++index) {
			int result = process.withPreparedDescription(thread, handle, [&](auto& prepared) {
				std::vector<uint8_t> source;
				if (prepared.prepareRead(4, source) || source.empty() || prepared.acceptRead(1)) { success = false; return; }
				output.push_back(source[0]); prepared.commit();
			});
			if (result) success = false;
		}
	};
	together([&] { consume(firstThread, first, left, leftOkay); }, [&] { consume(secondThread, duplicate, right, rightOkay); });
	left.insert(left.end(), right.begin(), right.end()); std::sort(left.begin(), left.end());
	check(leftOkay && rightOkay && left == bytes(all) && description(process, firstThread, first).offset == 128 &&
		description(process, secondThread, duplicate).offset == 128 && description(process, firstThread, independent).offset == 0,
		"concurrent injected prefixes consume every real source byte once through the shared cursor");
	for (const auto& current : {first, duplicate, independent}) closeHandle(process, firstThread, current);
	okay(process.detachDevelopmentFilesystem(), "prepared concurrent detach"); okay(authority.close(), "prepared concurrent close");
}

void supervisorCaptureControls(Process& process, int processDirectory,
	std::shared_ptr<const RetainedImageMemory>& image) {
	using Binding = RetainedImageMemoryFixture::CaptureBinding;
	Binding selected;
	okay(RetainedImageMemoryFixture::select(process, selected), "select fixture owner before supervisor exchange");
	const struct ucred supervisor{getpid(), getuid(), getgid()};
	for (int scenario = 0; scenario < 6; ++scenario) {
		const size_t before = descriptors();
		{
			int pair[2];
			require(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0,
				"create actual one-shot fixture owner channel");
			FD channel(pair[0]), peer(pair[1]);
			const int enabled = 1;
			require(setsockopt(peer.fd(), SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)) == 0 &&
				fcntl(channel.fd(), F_SETFD, 0) == 0, "model exec-inherited channel and kernel message credentials");
			const int nativeChannel = channel.fd(), sourceMemory = RetainedImageMemoryFixture::descriptor(image);
			bool brokerOkay = false;
			std::thread broker([&, peer = std::move(peer)]() mutable {
				Binding request;
				const ssize_t count = recv(peer.fd(), &request, sizeof(request), 0);
				const int channelFlags = fcntl(nativeChannel, F_GETFD);
				if (count != static_cast<ssize_t>(sizeof(request)) || std::memcmp(&request, &selected, sizeof(request)) ||
					channelFlags < 0 || !(channelFlags & FD_CLOEXEC)) return;
				if (scenario == 0) ++request.imageSequence;
				if (scenario == 4) { std::unique_lock lock(process._rwlock); ++process._lastExecAttempt; }
				const int passed[3]{scenario == 3 ? processDirectory : sourceMemory, sourceMemory, sourceMemory};
				// Three rights plus kernel credentials exceed the receiver's
				// fixed ancillary capacity and exercise actual MSG_CTRUNC cleanup.
				const size_t descriptorBytes = sizeof(int) * (scenario == 1 ? 2 : scenario == 2 ? 3 : 1);
				struct iovec payload{&request, sizeof(request)};
				alignas(cmsghdr) char ancillary[CMSG_SPACE(sizeof(passed))]{};
				struct msghdr message{};
				message.msg_iov = &payload; message.msg_iovlen = 1;
				message.msg_control = ancillary; message.msg_controllen = CMSG_SPACE(descriptorBytes);
				auto* header = CMSG_FIRSTHDR(&message);
				header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
				header->cmsg_len = CMSG_LEN(descriptorBytes);
				std::memcpy(CMSG_DATA(header), passed, descriptorBytes);
				brokerOkay = sendmsg(peer.fd(), &message, MSG_NOSIGNAL) == static_cast<ssize_t>(sizeof(request));
			});
			auto received = image;
			const int result = RetainedImageMemoryFixture::captureFromSupervisor(process,
				std::move(channel), supervisor, received);
			broker.join();
			if (scenario == 4) { std::unique_lock lock(process._rwlock); --process._lastExecAttempt; }
			require(brokerOkay, "controlled broker received exact initial binding and close-on-exec channel");
			if (scenario == 5) {
				check(result == 0 && received != image &&
					(fcntl(RetainedImageMemoryFixture::descriptor(received), F_GETFD) & FD_CLOEXEC),
					"exact supervisor packet publishes one close-on-exec image owner");
				image = std::move(received);
			} else {
				const int expected = scenario < 3 ? -EPROTO : scenario == 3 ? -EINVAL : -ESTALE;
				check(result == expected && received == image,
					"changed reply extra or truncated descriptors wrong object and replaced image preserve prior owner");
			}
		}
		check(descriptors() == before, "one-shot owner exchange retires channels and every rejected descriptor");
	}
}

void refusedReadSubmission(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "refused-read-submission"); fixture.file("file", "abcdefghijklmnop");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "refused read authority");
	Task task; auto process = std::make_shared<Process>(&task.value); process->nativeID = getpid();
	auto thread = process->addThread();
	okay(process->attachDevelopmentFilesystem(context(authority), 0022), "refused read attachment");
	DevelopmentHandle handle;
	okay(process->developmentFilesystemOpen(thread, "file", DataAccess::Read, false, handle), "refused read open");
	seek(*process, thread, handle, 3);
	FD proc(open("/proc/self", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	require(proc.fd() >= 0, "refused read owned image directory");
	const char* paths[]{"scalar", "vector", "positioned"};
	const char* selections[]{"current", "cancellation only", "dead Thread", "changed image",
		"changed admission", "pending exec before stale Thread", "dead Process before pending exec", "replaced owner"};
	for (unsigned path = 0; path < 3; ++path) {
		for (unsigned selection = 0; selection < (path ? 8U : 7U); ++selection) {
			auto parent = process->_blockingImageLifetime;
			auto domain = std::make_shared<BlockingCancellationDomain>(parent);
			require(domain->trySealIdle(), "seal only the fixture read domain");
			if (selection == 1) domain->requestCancellation(BlockingCancellationReason::ImageRetired);
			{
				std::unique_lock lock(process->_rwlock);
				process->_blockingImageDomain.swap(domain);
			}
			ProcessOperation operation;
			okay(process->_selectDevelopmentFilesystem(thread, &handle, operation), "select refused read");
			{
				std::unique_lock lock(process->_rwlock);
				process->_blockingImageDomain.swap(domain);
			}
			std::shared_ptr<const RetainedImageMemory> image;
			okay(RetainedImageMemoryFixture::capture(*process, proc.fd(), image), "capture refused read owner");
			std::weak_ptr<const RetainedImageMemory> lifetime = image;
			memoryDescriptor = RetainedImageMemoryFixture::descriptor(image);
			FD writer(fcntl(proc.fd(), F_DUPFD_CLOEXEC, 0));
			const int writerDescriptor = writer.fd();
			require(writerDescriptor >= 0, "capture refused read descriptor");
			std::array<uint8_t, 8> destination; destination.fill(0x5a);
			const auto address = reinterpret_cast<uintptr_t>(destination.data());
			const unsigned starts = blockingWorkerStarts, deliveries = deliveryCalls;
			const unsigned releases = lockedReleases;
			{
				std::unique_lock lock(process->_rwlock);
				std::unique_lock threadLock(thread->_rwlock);
				if (selection == 2 || selection == 5 || selection == 6) thread->_dead = true;
				if (selection == 3) ++process->_execImageSequence;
				if (selection == 4 || selection == 5 || selection == 6) ++process->_lastExecAttempt;
				if (selection == 5 || selection == 6) process->_pendingExecAttempts.emplace(1, nullptr);
				if (selection == 6) process->_dead = true;
			}
			size_t transferred = 97; int result = 99; bool compatibilityFailure = false;
			try {
				if (!path) result = process->_readFilesystemToMemory(std::move(operation), std::move(image),
					address, 4, transferred, std::move(writer));
				else result = process->_readFilesystemToMemory(std::move(operation), std::move(image),
					{{address, 2}, {address + 4, 2}}, path == 2, 9, transferred, std::move(writer), selection == 7);
			} catch (const std::logic_error& error) {
				compatibilityFailure = std::string(error.what()) == "Blocking work domain is permanently sealed";
			}
			{
				std::unique_lock lock(process->_rwlock);
				std::unique_lock threadLock(thread->_rwlock);
				thread->_dead = false; process->_dead = false;
				process->_execImageSequence = 0; process->_lastExecAttempt = 0;
				process->_pendingExecAttempts.clear();
			}
			memoryDescriptor = -1;
			const int expected = selection == 2 || selection == 6 ? -ESRCH : selection == 5 ? -EBUSY : -ESTALE;
			check((selection < 2 ? compatibilityFailure && result == 99 : !compatibilityFailure && result == expected) &&
				transferred == 97 && std::all_of(destination.begin(), destination.end(), [](uint8_t byte) { return byte == 0x5a; }) &&
				blockingWorkerStarts == starts && deliveryCalls == deliveries &&
				description(*process, thread, handle).offset == 3 && lifetime.expired() &&
				fcntl(writerDescriptor, F_GETFD) == -1 && errno == EBADF && lockedReleases == releases &&
				domain->activity().outstanding == 0 && parent->activity().outstanding == 0,
				std::string("sealed ") + paths[path] + " read: " + selections[selection] +
				" preserves selection status, bytes, count and cursor; releases captures outside locks");
		}
	}
	closeHandle(*process, thread, handle);
	okay(process->detachDevelopmentFilesystem(), "refused read detach"); okay(authority.close(), "refused read close");
}

void countedReadDelivery(const std::string& base, ComponentVolume config) {
	const std::string source = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
	Fixture fixture(base, "counted-read-delivery"); fixture.file("file", source);
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "counted read authority");
	Task task; auto process = std::make_shared<Process>(&task.value); process->nativeID = getpid();
	auto thread = process->addThread(), other = process->addThread(2, 12);
	okay(process->attachDevelopmentFilesystem(context(authority), 0022), "counted read attachment");
	DevelopmentHandle handle, duplicate, independent;
	okay(process->developmentFilesystemOpen(thread, "file", DataAccess::Read, false, handle), "counted read open");
	okay(process->developmentFilesystemDuplicate(thread, handle, duplicate), "counted read alias");
	okay(process->developmentFilesystemOpen(thread, "file", DataAccess::Read, false, independent), "counted independent open");
	FD proc(open("/proc/self", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	require(proc.fd() >= 0, "owned image directory");
	std::shared_ptr<const RetainedImageMemory> image;
	okay(RetainedImageMemoryFixture::capture(*process, proc.fd(), image), "capture owned fixture image");
	supervisorCaptureControls(*process, proc.fd(), image);
	memoryDescriptor = RetainedImageMemoryFixture::descriptor(image);
	check((fcntl(memoryDescriptor, F_GETFD) & FD_CLOEXEC) != 0,
		"private owner retains a close-on-exec native memory descriptor");
	const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
	auto* destination = static_cast<uint8_t*>(mmap(nullptr, page * 2, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
	require(destination != MAP_FAILED && munmap(destination + page, page) == 0, "owned anonymous destination and unmapped hole");
	std::memset(destination, 0x5a, page);
	const uintptr_t start = reinterpret_cast<uintptr_t>(destination);
	auto readTo = [&](const DevelopmentHandle& selected, uintptr_t address, size_t requested, size_t& delivered) {
		ProcessOperation operation;
		if (int error = process->_selectDevelopmentFilesystem(thread, &selected, operation)) return error;
		return process->_readFilesystemToMemory(std::move(operation), image, address, requested, delivered);
	};
	size_t delivered = 97; unsigned before = deliveryCalls;
	okay(readTo(handle, start + 16, 6, delivered), "deliver native full prefix");
	check(delivered == 6 && deliveryCalls == before + 1 &&
		std::memcmp(destination + 16, source.data(), 6) == 0 &&
		description(*process, other, duplicate).offset == 6 && description(*process, other, independent).offset == 0,
		"actual full memory delivery commits one shared cursor while independent open stays unchanged");
	okay(readTo(duplicate, start + page - 8, 16, delivered), "deliver native short prefix");
	check(delivered == 8 && std::memcmp(destination + page - 8, source.data() + 6, 8) == 0 &&
		description(*process, other, handle).offset == 14,
		"actual short delivery at an unmapped boundary counts only delivered bytes");
	delivered = 97; before = deliveryCalls;
	check(readTo(handle, start + page, 4, delivered) == -EFAULT && delivered == 97 &&
		deliveryCalls == before + 1 && description(*process, other, handle).offset == 14,
		"unmapped destination refusal preserves output count and cursor");
	before = deliveryCalls;
	okay(readTo(handle, UINTPTR_MAX, 0, delivered), "zero request does not touch destination");
	check(delivered == 0 && deliveryCalls == before && description(*process, other, handle).offset == 14,
		"zero request preserves the cursor without native delivery");
	seek(*process, other, handle, source.size());
	okay(readTo(handle, UINTPTR_MAX, 4, delivered), "source EOF does not touch destination");
	check(delivered == 0 && deliveryCalls == before && description(*process, other, handle).offset == source.size(),
		"source EOF remains an empty source result without native delivery");
	seek(*process, other, handle, 14);
	for (int error : {EINTR, EIO}) {
		deliveryError = error; delivered = 97; before = deliveryCalls;
		check(readTo(handle, start + 64, 4, delivered) == -(error == EIO ? EFAULT : error) &&
			delivered == 97 && deliveryCalls == before + 1 && description(*process, other, handle).offset == 14,
			"injected native refusal is reported once without retry or cursor progress");
	}
	zeroDelivery = true; delivered = 97; before = deliveryCalls;
	check(readTo(handle, start + 64, 4, delivered) == -ESRCH && delivered == 97 &&
		deliveryCalls == before + 1 && description(*process, other, handle).offset == 14,
		"nonempty native zero is image retirement rather than source EOF");
	before = deliveryCalls;
	check(readTo(handle, UINTPTR_MAX, 4, delivered) == -EOVERFLOW && delivered == 97 &&
		readTo(handle, start, 4097, delivered) == -EINVAL && delivered == 97 && deliveryCalls == before,
		"address and bounded request refusal preserve caller output before native delivery");
	seek(*process, other, handle, std::numeric_limits<off_t>::max() - 1);
	check(readTo(handle, start, 4, delivered) == -EOVERFLOW && delivered == 97 && deliveryCalls == before,
		"source offset overflow refuses before memory delivery");
	seek(*process, other, handle, 14);
	for (int error : {0, EAGAIN}) {
		blockingAdmissionError = error; delivered = 97; before = deliveryCalls;
		const int result = readTo(handle, start, 4, delivered);
		blockingAdmissionError = -1;
		check(result == -(error ? error : EIO) && delivered == 97 && deliveryCalls == before &&
			description(*process, other, handle).offset == 14,
			"blocking admission errors cannot report success or publish output without execution");
	}
	allocationFailureObserved = false; failAllocationCountdown = 0; delivered = 97;
	const int allocationResult = readTo(handle, start, 4, delivered); failAllocationCountdown = -1;
	check(allocationResult == -ENOMEM && allocationFailureObserved && delivered == 97 && deliveryCalls == before &&
		description(*process, other, handle).offset == 14,
		"pre-acceptance allocation failure preserves memory count and shared cursor");
	{
		auto foreign = std::make_shared<Process>(&task.value); foreign->identity = 8; foreign->nativeID = getpid();
		std::shared_ptr<const RetainedImageMemory> wrong;
		okay(RetainedImageMemoryFixture::capture(*foreign, proc.fd(), wrong), "separately bound fixture owner");
		ProcessOperation operation; okay(process->_selectDevelopmentFilesystem(thread, &handle, operation), "select exact binding control");
		check(process->_readFilesystemToMemory(std::move(operation), wrong, start, 1, delivered) == -ESTALE &&
			delivered == 97 && deliveryCalls == before, "owner identity mismatch refuses without publishing bytes or count");
	}
	for (int invalidation : {0, 1, 2}) {
		NativeGate prepared; readGate = &prepared; int result = 99; delivered = 97; before = deliveryCalls;
		std::thread caller([&] { result = readTo(handle, start + 64, 4, delivered); });
		prepared.wait();
		if (invalidation == 0) { std::unique_lock lock(thread->_rwlock); thread->_dead = true; }
		if (invalidation == 1) { std::unique_lock lock(process->_rwlock); ++process->_lastExecAttempt; }
		if (invalidation == 2) { std::unique_lock lock(process->_rwlock); process->_pendingExecAttempts.emplace(1, nullptr); }
		prepared.release(); caller.join();
		if (invalidation == 0) { std::unique_lock lock(thread->_rwlock); thread->_dead = false; }
		if (invalidation == 1) { std::unique_lock lock(process->_rwlock); --process->_lastExecAttempt; }
		if (invalidation == 2) { std::unique_lock lock(process->_rwlock); process->_pendingExecAttempts.clear(); }
		check(result == (invalidation == 0 ? -ESRCH : invalidation == 1 ? -ESTALE : -EBUSY) &&
			delivered == 97 && deliveryCalls == before && description(*process, other, handle).offset == 14,
			"final admission rejects retired thread, replaced image, and pending exec before any delivery");
	}
	{
		NativeGate copied; deliveredGate = &copied; int result = 99; delivered = 97;
		std::thread caller([&] { result = readTo(handle, start + 64, 4, delivered); });
		copied.wait();
		bool aliasAvailable = true, independentAvailable = false;
		okay(process->tryDescriptionLock(other, duplicate, aliasAvailable), "delivered alias lock");
		okay(process->tryDescriptionLock(other, independent, independentAvailable), "independent delivery lock");
		{ std::unique_lock lock(thread->_rwlock); thread->_dead = true; }
		copied.release(); caller.join();
		check(result == 0 && delivered == 4 && !aliasAvailable && independentAvailable &&
			std::memcmp(destination + 64, source.data() + 14, 4) == 0 && description(*process, other, duplicate).offset == 18,
			"delivered progress commits despite later caller retirement and keeps aliases serialized");
		{ std::unique_lock lock(thread->_rwlock); thread->_dead = false; }
	}
	before = allocationFreeCompletions; failAllocationAfterDelivery = true;
	okay(readTo(handle, start + 80, 3, delivered), "allocation-free delivery acceptance");
	check(delivered == 3 && allocationFreeCompletions == before + 1 &&
		description(*process, other, handle).offset == 21,
		"no allocation occurs between actual positive delivery and cursor commit");
	std::weak_ptr<const RetainedImageMemory> retained = image;
	abandonDeliveryCaller = true; bool abandoned = false; delivered = 97;
	try { (void)readTo(handle, start + 96, 4, delivered); } catch (const DeliveryCallerAbandoned&) { abandoned = true; }
	abandonDeliveryCaller = false; image.reset();
	check(abandoned && !retained.expired() && delivered == 97,
		"accepted callable owns target and operation after the caller loses its result path");
	std::thread worker([] { abandonedDeliveryWork(); }); worker.join();
	check(std::memcmp(destination + 96, source.data() + 21, 4) == 0 &&
		description(*process, other, duplicate).offset == 25 && delivered == 97,
		"owned work still delivers and commits after the caller is discarded");
	abandonedDeliveryWork = {}; memoryDescriptor = -1;
	check(retained.expired(), "last accepted-work owner retires the native image after completion");
	require(munmap(destination, page) == 0, "retire owned anonymous destination");
	closeHandle(*process, other, handle); closeHandle(*process, other, duplicate); closeHandle(*process, other, independent);
	okay(process->detachDevelopmentFilesystem(), "counted read detach"); okay(authority.close(), "counted read close");
}

void streamingReadDelivery(const std::string& base, ComponentVolume config) {
	std::string source(131089, '\0');
	for (size_t index = 0; index < source.size(); ++index) source[index] = static_cast<char>((index * 17 + 3) % 251);
	Fixture fixture(base, "streaming-read-delivery"); fixture.file("file", source);
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "streaming read authority");
	Task task; auto process = std::make_shared<Process>(&task.value); process->nativeID = getpid();
	auto thread = process->addThread(), other = process->addThread(2, 12);
	okay(process->attachDevelopmentFilesystem(context(authority), 0022), "streaming read attachment");
	DevelopmentHandle handle, alias, independent;
	okay(process->developmentFilesystemOpen(thread, "file", DataAccess::Read, false, handle), "streaming read open");
	okay(process->developmentFilesystemDuplicate(thread, handle, alias), "streaming read alias");
	okay(process->developmentFilesystemOpen(thread, "file", DataAccess::Read, false, independent), "streaming independent open");
	FD proc(open("/proc/self", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	require(proc.fd() >= 0, "streaming fixture image directory");
	std::shared_ptr<const RetainedImageMemory> image;
	okay(RetainedImageMemoryFixture::capture(*process, proc.fd(), image), "retain exact streaming fixture image");
	memoryDescriptor = RetainedImageMemoryFixture::descriptor(image);
	auto readTo = [&](const std::shared_ptr<Thread>& caller, const DevelopmentHandle& selected,
		std::vector<ReadDestination> destinations, bool positional, uint64_t offset, size_t& delivered,
		bool published = false) {
		ProcessOperation operation;
		if (int error = process->_selectDevelopmentFilesystem(caller, &selected, operation)) return error;
		return process->_readFilesystemToMemory(std::move(operation), image, std::move(destinations),
			positional, offset, delivered, FD(), published);
	};
	std::vector<uint8_t> destination(source.size() + 32, 0x5a);
	const uint64_t address = reinterpret_cast<uintptr_t>(destination.data());
	size_t delivered = 97; unsigned before = deliveryCalls;
	okay(readTo(thread, handle, {{address, source.size()}}, false, 0, delivered), "large scalar counted delivery");
	check(delivered == source.size() && deliveryCalls > before + 1 &&
		!std::memcmp(destination.data(), source.data(), source.size()) && destination.back() == 0x5a &&
		description(*process, other, alias).offset == source.size() && description(*process, other, independent).offset == 0,
		"one large scalar operation delivers exact bytes across bounded chunks and one aliased cursor");
	seek(*process, other, handle, 23);
	okay(readTo(thread, alias, {{address, 8193}}, true, 321, delivered), "large positional counted delivery");
	check(delivered == 8193 && !std::memcmp(destination.data(), source.data() + 321, delivered) &&
		description(*process, other, handle).offset == 23,
		"positional delivery spans source chunks without changing the shared offset");
	before = deliveryCalls;
	okay(readTo(thread, handle, {{UINT64_MAX, 0}}, false, 0, delivered), "public zero request");
	check(delivered == 0 && deliveryCalls == before && description(*process, other, alias).offset == 23,
		"zero request does not inspect an invalid destination or change the cursor");
	for (uint64_t end : {static_cast<uint64_t>(source.size()), static_cast<uint64_t>(INT64_MAX) - 1,
		static_cast<uint64_t>(INT64_MAX)}) {
		seek(*process, other, handle, static_cast<int64_t>(end));
		okay(readTo(thread, handle, {{UINT64_MAX, 8193}}, false, 0, delivered), "public EOF and offset-boundary read");
		check(delivered == 0 && deliveryCalls == before && description(*process, other, alias).offset == end,
			"EOF near the representable offset limit returns zero without destination access or overflow");
	}
	seek(*process, other, handle, 0);
	std::fill(destination.begin(), destination.end(), 0x5a);
	std::vector<ReadDestination> vectors;
	for (size_t index = 0; index < 1024; ++index)
		vectors.push_back({address + index * 128, index == 1023 ? 145U : 128U});
	okay(readTo(thread, alias, vectors, false, 0, delivered), "complete public vector capacity");
	check(delivered == source.size() && !std::memcmp(destination.data(), source.data(), source.size()) &&
		description(*process, other, handle).offset == source.size(),
		"all 1024 captured vectors participate in one coherent counted read");
	const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
	auto* boundary = static_cast<uint8_t*>(mmap(nullptr, page * 2, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
	require(boundary != MAP_FAILED && munmap(boundary + page, page) == 0, "owned vector boundary with unmapped suffix");
	const uint64_t boundaryAddress = reinterpret_cast<uintptr_t>(boundary);
	std::fill(destination.begin(), destination.end(), 0x5a);
	seek(*process, other, handle, 0);
	okay(readTo(thread, handle, {{address, 10}, {boundaryAddress + page - 8, 16}, {address + 32, 7}},
		false, 0, delivered), "positive prefix across vector boundary");
	check(delivered == 18 && !std::memcmp(destination.data(), source.data(), 10) &&
		!std::memcmp(boundary + page - 8, source.data() + 10, 8) && destination[32] == 0x5a &&
		description(*process, other, alias).offset == 18,
		"a vector destination fault returns only the real preceding prefix and leaves later vectors untouched");
	delivered = 97;
	check(readTo(thread, handle, {{boundaryAddress + page, 8}}, false, 0, delivered) == -EFAULT &&
		delivered == 97 && description(*process, other, alias).offset == 18,
		"a first destination fault preserves count and the shared cursor");
	before = deliveryCalls;
	check(readTo(thread, handle, {{address, static_cast<uint64_t>(INT64_MAX)}, {address, 1}}, false, 0, delivered) == -EINVAL &&
		readTo(thread, handle, std::vector<ReadDestination>(1025), false, 0, delivered) == -EINVAL &&
		delivered == 97 && deliveryCalls == before && description(*process, other, alias).offset == 18,
		"aggregate overflow and excessive vectors refuse before native delivery");
	okay(readTo(thread, handle, {}, false, 0, delivered), "zero-vector request");
	check(delivered == 0 && deliveryCalls == before && description(*process, other, alias).offset == 18,
		"zero vectors preserve the description without destination access");
	require(munmap(boundary, page) == 0, "retire vector boundary");

	// Park after the first real native transfer while another alias attempts
	// the same description. Each complete read must own one contiguous range.
	seek(*process, other, handle, 0);
	std::vector<uint8_t> left(65544), right(65544);
	NativeGate copied; deliveredGate = &copied;
	size_t leftCount = 97, rightCount = 97; int leftResult = 99, rightResult = 99;
	std::thread first([&] { leftResult = readTo(thread, handle,
		{{reinterpret_cast<uintptr_t>(left.data()), left.size()}}, false, 0, leftCount); });
	copied.wait();
	bool aliasAvailable = true, independentAvailable = false;
	okay(process->tryDescriptionLock(other, alias, aliasAvailable), "streaming alias lock");
	okay(process->tryDescriptionLock(other, independent, independentAvailable), "streaming independent lock");
	std::thread second([&] { rightResult = readTo(other, alias,
		{{reinterpret_cast<uintptr_t>(right.data()), right.size()}}, false, 0, rightCount); });
	copied.release(); first.join(); second.join();
	check(leftResult == 0 && rightResult == 0 && leftCount == left.size() && rightCount == right.size() &&
		!aliasAvailable && independentAvailable && !std::memcmp(left.data(), source.data(), left.size()) &&
		!std::memcmp(right.data(), source.data() + left.size(), right.size()) &&
		description(*process, other, handle).offset == left.size() + right.size(),
		"large concurrent alias reads cannot interleave their bounded source chunks");

	// This is an explicit component publication seam, not selected startup
	// admission. It exercises the actual worker's retained-owner recheck.
	{ std::unique_lock lock(process->_rwlock); process->_imageMemory = image; }
	RetainedImageMemoryFixture::InitialOwnerObservation observation;
	std::weak_ptr<const RetainedImageMemory> lifetime;
	okay(RetainedImageMemoryFixture::observeInitialOwner(*process, observation, lifetime), "observe real component owner");
	check(observation.binding.nativeProcess == getpid() && observation.binding.processIdentity == process->eternalID() &&
		observation.binding.imageSequence == 0 && observation.memoryDescriptor == memoryDescriptor &&
		observation.memoryInode != 0 && !lifetime.expired(),
		"owner observation preserves the exact Process image binding and only a weak lifetime");
	seek(*process, other, handle, 0);
	NativeGate retiring; deliveredGate = &retiring;
	int retirementResult = 99; delivered = 97;
	std::thread caller([&] { retirementResult = readTo(thread, handle,
		{{address, source.size()}}, false, 0, delivered, true); });
	retiring.wait();
	std::shared_ptr<const RetainedImageMemory> retired;
	{ std::unique_lock lock(process->_rwlock); retired = std::move(process->_imageMemory); }
	retired.reset(); image.reset();
	check(!lifetime.expired(), "accepted worker retains the image after publication retirement");
	retiring.release(); caller.join();
	check(retirementResult == 0 && delivered > 0 && delivered < source.size() &&
		!std::memcmp(destination.data(), source.data(), delivered) &&
		description(*process, other, alias).offset == delivered && lifetime.expired(),
		"owner retirement stops further chunks, commits actual progress, and closes the last memory owner");
	memoryDescriptor = -1;
	closeHandle(*process, other, handle); closeHandle(*process, other, alias); closeHandle(*process, other, independent);
	okay(process->detachDevelopmentFilesystem(), "streaming read detach"); okay(authority.close(), "streaming read close");
}

uint64_t directoryPosition(FilesystemAuthority& authority, const RecordedReference& object,
	const std::shared_ptr<DirectoryOpenDescription>& description) {
	Process::PreparedDirectoryControl prepared(*description);
	uint64_t position = UINT64_MAX;
	okay(prepared.seek(authority, object, 0, SeekOrigin::Current, position), "query prepared directory position");
	okay(prepared.commit(), "publish queried directory cookie");
	return position;
}

void preparedDirectories(const std::string& base, ComponentVolume config) {
	config.readOnly = true;
	Fixture fixture(base, "prepared-directories"); fixture.file("file", "data");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "prepared directory authority");
	okay(authority.bindReadonlyGuestDevice(41001), "prepared directory reporting device");
	RecordedReference root; okay(authority.root(root), "prepared directory root");
	for (uint32_t layout : {DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY,
		DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE}) {
		const size_t firstSize = layout == DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY ? 12 : 24;
		for (unsigned refusal = 0; refusal < 6; ++refusal) {
			auto description = Process::directoryDescriptionControl();
			{
				Process::PreparedDirectoryControl prepared(*description); std::vector<uint8_t> bytes;
				check(prepared.commit() == -EINVAL && prepared.base(8) == -EINVAL,
					"directory publication refuses unprepared or out-of-order acceptance");
				okay(prepared.prepare(authority, root, layout, 4096, bytes), "prepare strict directory batch");
				const size_t records = refusal == 0 ? bytes.size() - 1 : refusal == 1 ? bytes.size() + 1 : bytes.size();
				const int result = prepared.records(records, refusal == 2 ? -EIO : 0);
				if (refusal < 3) check(result == -EFAULT && prepared.base(8) == -EINVAL && prepared.commit() == -EINVAL,
					"short, excessive and failed record callbacks cannot publish a directory batch");
				else check(result == 0 && prepared.base(refusal == 3 ? 7 : refusal == 4 ? 9 : 8,
					refusal == 5 ? -EIO : 0) == -EFAULT && prepared.commit() == -EINVAL,
					"short, excessive and failed base callbacks cannot publish delivered directory records");
			}
			check(directoryPosition(authority, root, description) == 0,
				"refused directory delivery preserves the original position");
		}
		auto description = Process::directoryDescriptionControl();
		{
			Process::PreparedDirectoryControl prepared(*description); std::vector<uint8_t> bytes{0x5a};
			check(prepared.prepare(authority, root, layout, firstSize - 1, bytes) == -EINVAL &&
				bytes == std::vector<uint8_t>{0x5a} && prepared.commit() == -EINVAL,
				"capacity smaller than one complete directory record preserves bytes and position");
		}
		{
			Process::PreparedDirectoryControl prepared(*description); std::vector<uint8_t> bytes;
			okay(prepared.prepare(authority, root, layout, firstSize, bytes), "prepare exactly one directory record");
			check(bytes.size() == firstSize && prepared.prepare(authority, root, layout, 4096, bytes) == -EINVAL &&
				prepared.base(8) == -EINVAL && prepared.records(bytes.size()) == 0 &&
				prepared.records(bytes.size()) == -EINVAL && prepared.base(8) == 0 &&
				prepared.commit() == 0 && prepared.commit() == -EINVAL,
				"one prepared directory operation accepts ordered exact callbacks and commits only once");
		}
		{
			Process::PreparedDirectoryControl prepared(*description); uint64_t position = 91;
			int error = prepared.seek(authority, root, 1, SeekOrigin::Begin, position);
			if (layout == DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY)
				check(error == -EINVAL && position == 91,
					"legacy records do not issue an unseen end cookie before basep or a position query");
			else check(error == 0 && position == 1 && prepared.commit() == 0,
				"wide records issue their next-entry cookie only after complete delivery");
		}
		check(directoryPosition(authority, root, description) == 1, "query returns and issues the actual shared directory position");
		{
			Process::PreparedDirectoryControl prepared(*description); uint64_t position = 91;
			check(prepared.seek(authority, root, 2, SeekOrigin::Begin, position) == -EINVAL && position == 91 &&
				prepared.seek(authority, root, -1, SeekOrigin::Begin, position) == -EINVAL &&
				prepared.seek(authority, root, 1, SeekOrigin::Current, position) == -EINVAL &&
				prepared.seek(authority, root, 0, SeekOrigin::End, position) == -EINVAL &&
				prepared.seek(authority, root, 1, SeekOrigin::Begin, position) == 0 && position == 1 && prepared.commit() == 0,
				"directory seek accepts only zero or issued absolute cookies and zero current queries");
		}
		{
			Process::PreparedDirectoryControl prepared(*description); std::vector<uint8_t> bytes;
			okay(prepared.prepare(authority, root, layout, 4096, bytes), "prepare remaining directory records");
			okay(prepared.records(bytes.size()), "accept remaining directory records");
			okay(prepared.base(8), "accept remaining directory base"); okay(prepared.commit(), "commit directory end");
		}
		{
			Process::PreparedDirectoryControl prepared(*description); std::vector<uint8_t> bytes{0x5a};
			check(prepared.prepare(authority, root, layout, 4096, bytes) == 0 && bytes.empty() &&
				prepared.commit() == -EINVAL && prepared.records(0) == 0 && prepared.base(8) == 0 && prepared.commit() == 0,
				"directory EOF still requires exact base output before publishing its cookie");
		}
		check(directoryPosition(authority, root, description) == 3, "directory EOF retains the exact immutable end position");
	}
	root.reset(); okay(authority.close(), "prepared directory close");
}

uint64_t directoryWord(const uint8_t* value, unsigned width) {
	uint64_t result = 0; for (unsigned index = 0; index < width; ++index) result |= uint64_t(value[index]) << (index * 8);
	return result;
}

bool directoryBatchMatches(const uint8_t* bytes, size_t size, uint32_t layout,
	const std::vector<ReadonlyDirectoryEntry>& expected, size_t start, size_t& count) {
	const bool wide = layout == DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE;
	const size_t nameOffset = wide ? 21 : 8, alignment = wide ? 8 : 4;
	count = 0;
	for (size_t offset = 0; offset < size; ++count) {
		if (size - offset < nameOffset + 1 || start + count >= expected.size()) return false;
		const uint8_t* record = bytes + offset;
		const size_t length = directoryWord(record + (wide ? 16 : 4), 2);
		const size_t nameLength = directoryWord(record + (wide ? 18 : 7), wide ? 2 : 1);
		const auto& entry = expected[start + count];
		const uint8_t type = entry.kind == Kind::Directory ? 4 : entry.kind == Kind::Regular ? 8 : 10;
		if (length < nameOffset + nameLength + 1 || length > size - offset || length % alignment ||
			nameLength != entry.name.size() || directoryWord(record, wide ? 8 : 4) != entry.fileId ||
			record[wide ? 20 : 6] != type || std::memcmp(record + nameOffset, entry.name.data(), nameLength) ||
			(wide && directoryWord(record + 8, 8) != start + count + 1)) return false;
		for (size_t index = nameOffset + nameLength; index < length; ++index) if (record[index]) return false;
		offset += length;
	}
	return true;
}

void refusedDirectorySubmission(const std::string& base, ComponentVolume config) {
	config.readOnly = true;
	Fixture fixture(base, "refused-directory-submission"); fixture.file("file", "data");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "refused directory authority");
	okay(authority.bindReadonlyGuestDevice(41003), "refused directory reporting device");
	RecordedReference root; okay(authority.root(root), "refused directory root");
	Task task; auto process = std::make_shared<Process>(&task.value); process->nativeID = getpid();
	auto thread = process->addThread();
	okay(process->attachDevelopmentFilesystem(context(authority), 0022), "refused directory attachment");
	DevelopmentHandle handle;
	okay(process->developmentFilesystemOpenDirectory(thread, "/", false, handle), "refused directory retained handle");
	auto description = Process::directoryDescriptionControl();
	const uint32_t layout = DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE;
	{
		Process::PreparedDirectoryControl prepared(*description); std::vector<uint8_t> bytes;
		okay(prepared.prepare(authority, root, layout, 24, bytes), "prepare nonzero refused directory position");
		okay(prepared.records(bytes.size()), "accept initial refused directory record");
		okay(prepared.base(sizeof(uint64_t)), "accept initial refused directory base");
		okay(prepared.commit(), "commit nonzero refused directory position");
	}
	require(directoryPosition(authority, root, description) == 1, "refused directory starts at a nonzero position");
	FD proc(open("/proc/self", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	require(proc.fd() >= 0, "refused directory owned image directory");
	const char* selections[]{"current", "cancellation only", "dead Thread", "changed image", "changed admission",
		"pending exec before dead Thread", "dead Process before pending exec", "unsupported architecture",
		"changed image before unsupported architecture", "dead Thread before unsupported architecture", "unpublished owner"};
	for (unsigned selection = 0; selection < 11; ++selection) {
		auto parent = process->_blockingImageLifetime;
		auto domain = std::make_shared<BlockingCancellationDomain>(parent);
		require(domain->trySealIdle(), "seal only the fixture directory domain");
		if (selection == 1) domain->requestCancellation(BlockingCancellationReason::ImageRetired);
		{
			std::unique_lock lock(process->_rwlock);
			process->_blockingImageDomain.swap(domain);
		}
		ProcessOperation operation;
		okay(process->_selectDevelopmentFilesystem(thread, &handle, operation), "select refused directory");
		Process::directoryOperationControl(operation, description);
		{
			std::unique_lock lock(process->_rwlock);
			process->_blockingImageDomain.swap(domain);
		}
		std::shared_ptr<const RetainedImageMemory> image;
		okay(RetainedImageMemoryFixture::capture(*process, proc.fd(), image), "capture refused directory owner");
		std::weak_ptr<const RetainedImageMemory> lifetime = image;
		memoryDescriptor = RetainedImageMemoryFixture::descriptor(image);
		FD captured(fcntl(proc.fd(), F_DUPFD_CLOEXEC, 0)); const int capturedDescriptor = captured.fd();
		require(capturedDescriptor >= 0, "capture refused directory descriptor");
		std::array<uint8_t, 256> destination; destination.fill(0x5a);
		std::array<uint8_t, sizeof(uint64_t)> baseBytes; baseBytes.fill(0xa5);
		const auto address = reinterpret_cast<uintptr_t>(destination.data());
		const auto baseAddress = reinterpret_cast<uintptr_t>(baseBytes.data());
		const unsigned starts = blockingWorkerStarts, deliveries = deliveryCalls, releases = lockedReleases;
		{
			std::unique_lock lock(process->_rwlock);
			std::unique_lock threadLock(thread->_rwlock);
			if (selection == 2 || selection == 5 || selection == 6 || selection == 9) thread->_dead = true;
			if (selection == 3 || selection == 8) ++process->_execImageSequence;
			if (selection == 4 || selection == 5 || selection == 6) ++process->_lastExecAttempt;
			if (selection == 5 || selection == 6) process->_pendingExecAttempts.emplace(1, nullptr);
			if (selection == 6) process->_dead = true;
			if (selection >= 7 && selection <= 9) process->_architecture = Process::Architecture::i386;
		}
		uint64_t transferred = 97; int result = 99; bool compatibilityFailure = false;
		try {
			result = process->_enumerateFilesystemToMemory(std::move(operation), std::move(image), address,
				destination.size(), baseAddress, layout, transferred, std::move(captured), selection == 10);
		} catch (const std::logic_error& error) {
			compatibilityFailure = std::string(error.what()) == "Blocking work domain is permanently sealed";
		}
		{
			std::unique_lock lock(process->_rwlock);
			std::unique_lock threadLock(thread->_rwlock);
			thread->_dead = false; process->_dead = false;
			process->_execImageSequence = 0; process->_lastExecAttempt = 0;
			process->_pendingExecAttempts.clear(); process->_architecture = Process::Architecture::x86_64;
		}
		memoryDescriptor = -1;
		const int expected = selection == 2 || selection == 6 || selection == 9 ? -ESRCH :
			selection == 5 ? -EBUSY : selection == 7 || selection == 10 ? -EOPNOTSUPP : -ESTALE;
		check((selection < 2 ? compatibilityFailure && result == 99 : !compatibilityFailure && result == expected) &&
			transferred == 97 && std::all_of(destination.begin(), destination.end(), [](uint8_t byte) { return byte == 0x5a; }) &&
			std::all_of(baseBytes.begin(), baseBytes.end(), [](uint8_t byte) { return byte == 0xa5; }) &&
			blockingWorkerStarts == starts && deliveryCalls == deliveries &&
			directoryPosition(authority, root, description) == 1 && lifetime.expired() &&
			fcntl(capturedDescriptor, F_GETFD) == -1 && errno == EBADF && lockedReleases == releases &&
			domain->activity().outstanding == 0 && parent->activity().outstanding == 0,
			std::string("sealed directory: ") + selections[selection] +
			" preserves selection status, records, base, count and position; releases captures outside locks");
	}
	closeHandle(*process, thread, handle); root.reset(); description.reset();
	okay(process->detachDevelopmentFilesystem(), "refused directory detach"); okay(authority.close(), "refused directory close");
}

void countedDirectoryDelivery(const std::string& base, ComponentVolume config) {
	config.readOnly = true;
	Fixture fixture(base, "counted-directory-delivery");
	for (unsigned index = 0; index < 256; ++index) {
		char number[5]; std::snprintf(number, sizeof(number), "%03u-", index);
		fixture.file(std::string(number) + std::string(251, 'x'), "data");
	}
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "counted directory authority");
	okay(authority.bindReadonlyGuestDevice(41002), "counted directory reporting device");
	Task task; auto process = std::make_shared<Process>(&task.value); process->nativeID = getpid();
	auto thread = process->addThread(), other = process->addThread(2, 12);
	okay(process->attachDevelopmentFilesystem(context(authority), 0022), "counted directory attachment");
	DevelopmentHandle handle, alias, independent;
	okay(process->developmentFilesystemOpenDirectory(thread, "/", false, handle), "counted directory retained handle");
	okay(process->developmentFilesystemDuplicate(thread, handle, alias), "counted directory retained alias");
	okay(process->developmentFilesystemOpenDirectory(thread, "/", false, independent), "counted independent directory handle");
	// The legacy development table has object-only directory entries. Supply
	// descriptions only to captured component operations; this does not create
	// selected startup admission or model public inert-lease identity.
	auto shared = Process::directoryDescriptionControl(), separate = Process::directoryDescriptionControl();
	auto select = [&](const std::shared_ptr<Thread>& caller, const DevelopmentHandle& selected, ProcessOperation& operation) {
		int error = process->_selectDevelopmentFilesystem(caller, &selected, operation);
		if (!error) Process::directoryOperationControl(operation, same(selected, independent) ? separate : shared);
		return error;
	};
	std::vector<ReadonlyDirectoryEntry> expected; uint64_t total = 0;
	{
		ProcessOperation operation; okay(select(thread, handle, operation), "select counted directory identity");
		okay(Process::directoryEntriesControl(operation, 1024, expected, total), "expected immutable directory entries");
	}
	check(expected.size() == 258 && total == expected.size(), "large directory fixture spans several complete record batches");
	FD proc(open("/proc/self", O_RDONLY | O_DIRECTORY | O_CLOEXEC)); require(proc.fd() >= 0, "counted directory fixture image");
	std::shared_ptr<const RetainedImageMemory> image;
	okay(RetainedImageMemoryFixture::capture(*process, proc.fd(), image), "retain counted directory fixture image");
	memoryDescriptor = RetainedImageMemoryFixture::descriptor(image);
	const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
	const size_t mapped = DSERVER_READONLY_FILESYSTEM_DIRECTORY_BATCH_LIMIT + page;
	auto* destination = static_cast<uint8_t*>(mmap(nullptr, mapped + page, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
	require(destination != MAP_FAILED && munmap(destination + mapped, page) == 0, "directory destination with unmapped suffix");
	const uint64_t address = reinterpret_cast<uintptr_t>(destination), baseAddress = address + mapped - 128;
	auto* baseBytes = destination + mapped - 128;
	auto enumerate = [&](const std::shared_ptr<Thread>& caller, const DevelopmentHandle& selected,
		uint64_t target, uint64_t requested, uint64_t baseTarget, uint32_t layout, uint64_t& count) {
		ProcessOperation operation; if (int error = select(caller, selected, operation)) return error;
		return process->_enumerateFilesystemToMemory(std::move(operation), image, target, requested,
			baseTarget, layout, count, FD(), false);
	};
	auto seekDirectory = [&](const DevelopmentHandle& selected, int64_t offset, SeekOrigin origin, uint64_t& position) {
		ProcessOperation operation; if (int error = select(other, selected, operation)) return error;
		return process->_seekFilesystemDirectory(operation, offset, origin, position, false);
	};
	auto position = [&](const DevelopmentHandle& selected) {
		uint64_t result = UINT64_MAX; okay(seekDirectory(selected, 0, SeekOrigin::Current, result), "counted directory position"); return result;
	};
	auto rewind = [&] { uint64_t result = 97; okay(seekDirectory(handle, 0, SeekOrigin::Begin, result), "rewind counted directory"); };
	for (uint32_t layout : {DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY,
		DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE}) {
		rewind(); size_t consumed = 0, batches = 0; uint64_t delivered = 97;
		while (consumed < expected.size()) {
			std::memset(destination, 0x5a, mapped); const auto& selected = batches % 2 ? alias : handle;
			okay(enumerate(thread, selected, address, 8192, baseAddress, layout, delivered), "counted directory refill");
			size_t count = 0;
			check(delivered > 0 && delivered <= 8192 && directoryBatchMatches(destination, delivered, layout, expected, consumed, count) &&
				count > 0 && directoryWord(baseBytes, 8) == consumed && destination[8192 - 1] == 0x5a,
				"a real directory refill writes complete ABI records, start cookie and no optional EOF footer");
			if (!count) throw std::runtime_error("directory refill made no complete progress");
			consumed += count; ++batches;
			check(position(alias) == consumed && position(independent) == 0,
				"directory aliases share each committed batch while an independent open remains at zero");
		}
		check(batches > 3 && consumed == expected.size(), "all long-name records survive multiple bounded refills exactly once");
		unsigned before = deliveryCalls;
		okay(enumerate(thread, handle, UINT64_MAX, 8192, baseAddress, layout, delivered), "directory EOF with ignored destination");
		check(delivered == 0 && deliveryCalls == before + 1 && directoryWord(baseBytes, 8) == expected.size(),
			"directory EOF does not inspect the record destination and still delivers its base cookie");
		delivered = 97; before = deliveryCalls;
		check(enumerate(thread, handle, UINT64_MAX, 0, baseAddress, layout, delivered) == -EINVAL &&
			enumerate(thread, handle, address, UINT64_MAX, baseAddress, layout, delivered) == -EINVAL &&
			delivered == 97 && deliveryCalls == before,
			"zero and unrepresentable public directory requests refuse before outputs");
		check(enumerate(thread, handle, UINT64_MAX, 8192, address + mapped, layout, delivered) == -EFAULT &&
			delivered == 97 && position(handle) == expected.size(), "directory EOF still faults on an unavailable base destination");
		rewind(); std::memset(destination, 0x5a, mapped);
		okay(enumerate(thread, handle, address, INT64_MAX, baseAddress, layout, delivered), "bounded large directory request");
		size_t count = 0;
		check(delivered <= DSERVER_READONLY_FILESYSTEM_DIRECTORY_BATCH_LIMIT && delivered > 60000 &&
			directoryBatchMatches(destination, delivered, layout, expected, 0, count) && position(alias) == count &&
			destination[DSERVER_READONLY_FILESYSTEM_DIRECTORY_BATCH_LIMIT] == 0x5a,
			"larger public directory requests return a bounded whole-record batch without inspecting their unused capacity");
		for (unsigned fault = 0; fault < 5; ++fault) {
			rewind(); std::memset(destination, 0x5a, mapped); delivered = 97; before = deliveryCalls;
			const uint64_t target = fault == 0 ? address + mapped : fault == 1 ? address + mapped - 32 :
				fault == 2 ? UINT64_MAX : address;
			const uint64_t cookie = fault == 3 ? address + mapped : fault == 4 ? address + mapped - 4 : baseAddress;
			const int result = enumerate(thread, handle, target, 8192, cookie, layout, delivered);
			check(result == -EFAULT && delivered == 97 && position(alias) == 0 &&
				deliveryCalls == before + (fault == 2 ? 0 : fault >= 3 ? 2 : 1) &&
				(fault >= 3 || directoryWord(baseBytes, 8) == UINT64_C(0x5a5a5a5a5a5a5a5a)),
				"data holes, partial data, arithmetic refusal and failed base writes preserve count and directory position");
			if (fault == 1) check(directoryWord(destination + mapped - 32 +
				(layout == DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE ? 16 : 4), 2) ==
				(layout == DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE ? 24U : 12U),
				"partial directory data may remain in memory without becoming cursor progress");
			if (fault >= 3) check(directoryWord(destination +
				(layout == DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE ? 16 : 4), 2) ==
				(layout == DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE ? 24U : 12U),
				"base failure is ordered after actual record delivery and does not claim rollback");
		}
	}
	const uint32_t wide = DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE;
	uint64_t delivered = 97; unsigned before = deliveryCalls;
	process->_architecture = Process::Architecture::i386;
	check(enumerate(thread, handle, address, 8192, baseAddress, wide, delivered) == -EOPNOTSUPP &&
		delivered == 97 && deliveryCalls == before, "selected directory base width refuses an unqualified process architecture");
	process->_architecture = Process::Architecture::x86_64;
	{
		auto foreign = std::make_shared<Process>(&task.value); foreign->identity = 8; foreign->nativeID = getpid();
		std::shared_ptr<const RetainedImageMemory> wrong;
		okay(RetainedImageMemoryFixture::capture(*foreign, proc.fd(), wrong), "foreign directory fixture owner");
		ProcessOperation operation; okay(select(thread, handle, operation), "select directory owner refusal");
		check(process->_enumerateFilesystemToMemory(std::move(operation), wrong, address, 8192, baseAddress, wide,
			delivered, FD(), false) == -ESTALE && delivered == 97 && deliveryCalls == before,
			"directory delivery refuses a memory owner for a different Process identity");
	}
	for (int error : {0, EAGAIN}) {
		blockingAdmissionError = error;
		const int result = enumerate(thread, handle, address, 8192, baseAddress, wide, delivered);
		blockingAdmissionError = -1;
		check(result == -(error ? error : EIO) && delivered == 97 && deliveryCalls == before && position(alias) == 0,
			"unexecuted directory work cannot report success or cursor progress");
	}
	{
		rewind(); std::memset(destination, 0x5a, mapped);
		NativeGate copied; deliveredGate = &copied; int result = 99;
		std::thread caller([&] { result = enumerate(thread, handle, address, 8192, baseAddress, wide, delivered); });
		copied.wait();
		const bool aliasAvailable = Process::tryDirectoryDescriptionLock(*shared);
		const bool independentAvailable = Process::tryDirectoryDescriptionLock(*separate);
		{ std::unique_lock lock(thread->_rwlock); thread->_dead = true; }
		copied.release(); caller.join();
		{ std::unique_lock lock(thread->_rwlock); thread->_dead = false; }
		check(result == -ESRCH && delivered == 97 && !aliasAvailable && independentAvailable &&
			deliveryCalls == before + 1 && position(alias) == 0 &&
			directoryWord(baseBytes, 8) == UINT64_C(0x5a5a5a5a5a5a5a5a),
			"retirement between records and base refuses further output and publication while holding the shared description");
	}
	before = allocationFreeCompletions; failAllocationAfterDelivery = true;
	okay(enumerate(thread, alias, address, 8192, baseAddress, wide, delivered), "allocation-free directory acceptance");
	check(delivered > 0 && allocationFreeCompletions == before + 1 && position(handle) > 0,
		"directory output acceptance and cursor publication require no allocation after the first actual write");
	rewind(); delivered = 97;
	std::weak_ptr<const RetainedImageMemory> retained = image;
	abandonDeliveryCaller = true; bool abandoned = false;
	try { (void)enumerate(thread, handle, address, 8192, baseAddress, wide, delivered); }
	catch (const DeliveryCallerAbandoned&) { abandoned = true; }
	abandonDeliveryCaller = false; image.reset();
	check(abandoned && !retained.expired() && delivered == 97,
		"accepted directory work retains the exact memory owner after the caller loses its result path");
	std::thread worker([] { abandonedDeliveryWork(); }); worker.join();
	check(position(alias) > 0 && directoryWord(baseBytes, 8) == 0 && delivered == 97,
		"accepted directory work completes ordered outputs and cursor publication without the discarded caller");
	abandonedDeliveryWork = {}; memoryDescriptor = -1;
	check(retained.expired(), "completed directory work releases its final retained image owner");
	require(munmap(destination, mapped) == 0, "retire directory destination");
	closeHandle(*process, other, handle); closeHandle(*process, other, alias); closeHandle(*process, other, independent);
	okay(process->detachDevelopmentFilesystem(), "counted directory detach"); okay(authority.close(), "counted directory close");
}

void revisionOverflow(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "description-revision-overflow"); auto record = metadata(Kind::Regular); record.contentRevision = UINT64_MAX;
	fixture.file("file", "unchanged", record);
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "revision authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "revision attachment");
	DevelopmentHandle handle; okay(process.developmentFilesystemOpen(thread, "file", DataAccess::ReadWrite, false, handle), "revision open");
	auto result = process.developmentFilesystemWriteSequential(thread, handle, bytes("x"));
	check(result.error == -EOVERFLOW && !result.nativeAttempted && result.transferred == 0 && result.authorityState == ComponentState::ActiveDevelopment &&
		nativeRead(fixture.root.fd(), "file") == "unchanged" && description(process, thread, handle).offset == 0,
		"content revision exhaustion refuses before native progress and does not wrap");
	result = process.developmentFilesystemWriteSequential(thread, handle, {});
	check(result.error == 0 && result.transferred == 0 && !result.nativeAttempted,
		"empty transfer does not consume an exhausted content revision");
	closeHandle(process, thread, handle); okay(process.detachDevelopmentFilesystem(), "revision detach"); okay(authority.close(), "revision close");
}

void writeFailures(const std::string& base, ComponentVolume config) {
	const std::pair<FaultPoint, const char*> points[] = {
		{FaultPoint::BeforeNativeMutation, "before-native"}, {FaultPoint::NativeSync, "native-sync"},
		{FaultPoint::AfterNativeMutation, "after-native"}, {FaultPoint::RecordWrite, "record-write"},
		{FaultPoint::RecordWritten, "record-written"}, {FaultPoint::RecordSync, "record-sync"},
		{FaultPoint::RecordRename, "record-rename"}, {FaultPoint::RecordRenamed, "record-renamed"}, {FaultPoint::StoreSync, "store-sync"}
	};
	for (const auto& point : points) {
		Fixture fixture(base, std::string("description-fault-") + point.second); fixture.file("file", "original");
		auto fault = std::make_shared<OneFault>(); FilesystemAuthority authority;
		okay(fixture.admit(authority, fault, config), "fault authority");
		Task task; Process process(&task.value); auto thread = process.addThread();
		okay(process.attachDevelopmentFilesystem(context(authority), 0022), "fault attachment");
		DevelopmentHandle handle; okay(process.developmentFilesystemOpen(thread, "file", DataAccess::ReadWrite, false, handle), "fault open");
		seek(process, thread, handle, 2); fault->arm(point.first);
		auto result = process.developmentFilesystemWriteSequential(thread, handle, bytes("ZZ"));
		const bool native = point.first != FaultPoint::BeforeNativeMutation;
		const bool attemptedPublication = native && point.first != FaultPoint::NativeSync;
		check(result.error == -EIO && result.transferred == (native ? 2u : 0u) && result.nativeAttempted == native &&
			result.publication == (attemptedPublication ? WritePublication::Unconfirmed : WritePublication::NotAttempted) &&
			result.authorityState == ComponentState::Poisoned && authority.state() == ComponentState::Poisoned && fault->hits == 1,
			std::string("counted failure preserves native progress and exact publication acknowledgement: ") + point.second);
		check(description(process, thread, handle).offset == (native ? 4u : 2u) &&
			nativeRead(fixture.root.fd(), "file") == (native ? "orZZinal" : "original"),
			std::string("failure cursor follows reported bytes and never claims native rollback: ") + point.second);
		std::vector<uint8_t> data = bytes("sentinel"); uint64_t position = 777;
		auto later = process.developmentFilesystemWriteSequential(thread, handle, bytes("x"));
		check(later.error == -EUCLEAN && later.transferred == 0 && !later.nativeAttempted && later.authorityState == ComponentState::Poisoned &&
			process.developmentFilesystemReadSequential(thread, handle, 1, data) == -EUCLEAN && data == bytes("sentinel") &&
			process.developmentFilesystemSeek(thread, handle, 0, SeekOrigin::Begin, position) == -EUCLEAN && position == 777,
			std::string("poison withdraws later data and seek without hiding diagnostic cursor: ") + point.second);
		closeHandle(process, thread, handle); okay(process.detachDevelopmentFilesystem(), "fault detach");
		check(authority.close() == -EUCLEAN, "failed mutation cannot be acknowledged as clean authority close");
	}
	for (bool returnZero : {false, true}) {
		Fixture fixture(base, returnZero ? "description-zero-native" : "description-native-error"); fixture.file("file", "unchanged");
		FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "native refusal authority");
		Task task; Process process(&task.value); auto thread = process.addThread();
		okay(process.attachDevelopmentFilesystem(context(authority), 0022), "native refusal attachment");
		DevelopmentHandle handle; okay(process.developmentFilesystemOpen(thread, "file", DataAccess::ReadWrite, false, handle), "native refusal open");
		seek(process, thread, handle, 2);
		okay(process.developmentFilesystemSetStatusFlags(thread, handle, DescriptionFlags::Append), "no-progress append flag");
		zeroWrite = returnZero; writeError = returnZero ? 0 : ENOSPC;
		auto result = process.developmentFilesystemWriteSequential(thread, handle, bytes("XX")); zeroWrite = false; writeError = 0;
		check(result.error == (returnZero ? -EIO : -ENOSPC) && result.nativeAttempted && result.transferred == 0 && result.startOffset == 9 &&
			result.publication == WritePublication::NotAttempted && result.authorityState == ComponentState::Poisoned &&
			description(process, thread, handle).offset == 2 && nativeRead(fixture.root.fd(), "file") == "unchanged",
			returnZero ? "injected zero append result preserves prior cursor and existing poison policy" :
			"injected no-progress append errno preserves prior cursor and existing poison policy");
		closeHandle(process, thread, handle); okay(process.detachDevelopmentFilesystem(), "native refusal detach");
	}
	Fixture fixture(base, "description-allocation-after-native"); fixture.file("file", "original");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "post-native allocation authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "post-native allocation attachment");
	DevelopmentHandle handle; okay(process.developmentFilesystemOpen(thread, "file", DataAccess::ReadWrite, false, handle), "post-native allocation open");
	allocationFailureObserved = false; allocateAfterWrite = true;
	auto result = process.developmentFilesystemWriteSequential(thread, handle, bytes("ZZZ")); failAllocationCountdown = -1;
	check(result.error == -ENOMEM && allocationFailureObserved && result.transferred == 3 && result.nativeAttempted &&
		result.publication == WritePublication::Unconfirmed && result.authorityState == ComponentState::Poisoned &&
		description(process, thread, handle).offset == 3 && nativeRead(fixture.root.fd(), "file") == "ZZZginal",
		"actual record allocation failure after native write keeps bytes cursor and unconfirmed publication evidence");
	closeHandle(process, thread, handle); okay(process.detachDevelopmentFilesystem(), "post-native allocation detach");
}


void placementFailureCursors(const std::string& base, ComponentVolume config) {
	for (bool append : {false, true}) {
		Fixture fixture(base, append ? "description-partial-append-failure" : "description-partial-position-failure");
		fixture.file("file", "original"); auto fault = std::make_shared<OneFault>();
		FilesystemAuthority authority; okay(fixture.admit(authority, fault, config), "placement failure authority");
		Task task; Process process(&task.value); auto thread = process.addThread();
		okay(process.attachDevelopmentFilesystem(context(authority), 0022), "placement failure attachment");
		DevelopmentHandle handle, duplicate;
		okay(process.developmentFilesystemOpen(thread, "file", DataAccess::ReadWrite, false, handle), "placement failure open");
		okay(process.developmentFilesystemDuplicate(thread, handle, duplicate), "placement failure duplicate");
		okay(process.developmentFilesystemSetStatusFlags(thread, handle, DescriptionFlags::Append), "placement failure append flag");
		seek(process, thread, handle, 3); fault->arm(FaultPoint::RecordRenamed); writeCap = 2;
		auto result = append ? process.developmentFilesystemWriteSequential(thread, handle, bytes("XYZ")) :
			process.developmentFilesystemWriteCounted(thread, handle, 1, bytes("XYZ"));
		writeCap = -1;
		check(result.error == -EIO && result.requested == 3 && result.transferred == 2 && result.nativeAttempted &&
			result.startOffset == (append ? 8u : 1u) && result.publication == WritePublication::Unconfirmed &&
			result.authorityState == ComponentState::Poisoned && nativeRead(fixture.root.fd(), "file") == (append ? "originalXY" : "oXYginal"),
			append ? "short append preserves real EOF progress after unconfirmed record rename" :
			"short positional write ignores append and preserves progress after unconfirmed record rename");
		check(description(process, thread, handle).offset == (append ? 10u : 3u) &&
			description(process, thread, duplicate).offset == (append ? 10u : 3u),
			append ? "poisoned partial append updates both duplicate cursors to selected EOF plus count" :
			"poisoned partial positional write leaves both duplicate cursors unchanged");
		closeHandle(process, thread, handle); closeHandle(process, thread, duplicate);
		okay(process.detachDevelopmentFilesystem(), "placement failure detach");
	}
}

void currentWriterAndBounds(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "description-current-writer"); fixture.file("file", "original", metadata(Kind::Regular, 101, 201, 06755));
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "writer authority");
	Task task(0); Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "writer attachment");
	DevelopmentHandle handle; okay(process.developmentFilesystemOpen(thread, "file", DataAccess::ReadWrite, false, handle), "writer open");
	auto result = process.developmentFilesystemWriteSequential(thread, handle, bytes("R"));
	RecordedStatus recorded; okay(process.developmentFilesystemStatus(thread, handle, recorded), "root writer metadata");
	check(confirmed(result, 1, 0) && recorded.metadata.mode == 06755, "counted write retains the existing virtual-root set-ID exception");
	require(pthread_mutex_lock(&task.value.xnu_task.lock) == 0, "controlled credential transition lock");
	task.value.credentials.effective_uid = 101;
	require(pthread_mutex_unlock(&task.value.xnu_task.lock) == 0, "controlled credential transition unlock");
	result = process.developmentFilesystemWriteSequential(thread, handle, bytes("N"));
	okay(process.developmentFilesystemStatus(thread, handle, recorded), "current nonroot writer metadata");
	check(confirmed(result, 1, 1) && recorded.metadata.mode == 0755 && recorded.metadata.contentRevision == 3,
		"counted write uses the current actual task identity instead of caching the open-time writer");
	std::vector<uint8_t> tooLarge(1024 * 1024 + 1, 'x');
	result = process.developmentFilesystemWriteSequential(thread, handle, tooLarge);
	check(result.error == -EFBIG && result.requested == tooLarge.size() && result.transferred == 0 && !result.nativeAttempted &&
		result.authorityState == ComponentState::ActiveDevelopment && description(process, thread, handle).offset == 2 &&
		nativeRead(fixture.root.fd(), "file") == "RNiginal", "bounded counted transfer refuses excess size before mutation or cursor change");
	result = process.developmentFilesystemWriteCounted(thread, handle, UINT64_MAX, bytes("x"));
	check(result.error == -EFBIG && !result.offsetSelected && !result.nativeAttempted && description(process, thread, handle).offset == 2,
		"unrepresentable explicit offset refuses without changing a valid shared cursor");
	result = authority.writeCounted({}, credentials(), 0, static_cast<WritePlacement>(99), {});
	check(result.error == -EINVAL && !result.nativeAttempted && result.authorityState == ComponentState::ActiveDevelopment,
		"unknown internal counted-write placement refuses before native access");
	closeHandle(process, thread, handle); okay(process.detachDevelopmentFilesystem(), "writer detach"); okay(authority.close(), "writer close");
}

void concurrency(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "description-concurrency"); std::string all(128, '\0');
	for (size_t i = 0; i < all.size(); ++i) all[i] = static_cast<char>(i);
	fixture.file("file", all); fixture.file("append", ""); fixture.alias("append", "append-alias");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "concurrency authority");
	Task task; Process process(&task.value); auto firstThread = process.addThread(), secondThread = process.addThread(2, 12);
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "concurrency attachment");
	DevelopmentHandle first, duplicate;
	okay(process.developmentFilesystemOpen(firstThread, "file", DataAccess::ReadWrite, false, first), "concurrent reader");
	okay(process.developmentFilesystemDuplicate(firstThread, first, duplicate), "concurrent duplicate reader");
	std::vector<uint8_t> left, right; left.reserve(64); right.reserve(64); bool leftOkay = true, rightOkay = true;
	auto readMany = [&](const std::shared_ptr<Thread>& thread, const DevelopmentHandle& handle, std::vector<uint8_t>& output, bool& success) {
		for (unsigned i = 0; i < 64; ++i) {
			std::vector<uint8_t> value;
			int error = process.developmentFilesystemReadSequential(thread, handle, 1, value);
			if (error || value.size() != 1) success = false; else output.push_back(value[0]);
		}
	};
	together([&] { readMany(firstThread, first, left, leftOkay); }, [&] { readMany(secondThread, duplicate, right, rightOkay); });
	left.insert(left.end(), right.begin(), right.end()); std::sort(left.begin(), left.end());
	check(leftOkay && rightOkay && left == bytes(all) && description(process, firstThread, first).offset == 128 &&
		description(process, secondThread, duplicate).offset == 128,
		"concurrent duplicate reads consume every expected byte exactly once through a shared cursor");
	closeHandle(process, firstThread, first); closeHandle(process, firstThread, duplicate);
	DevelopmentHandle a, b;
	okay(process.developmentFilesystemOpen(firstThread, "append", DataAccess::ReadWrite, false, a), "first independent appender");
	okay(process.developmentFilesystemOpen(secondThread, "append-alias", DataAccess::ReadWrite, false, b), "second independent appender");
	okay(process.developmentFilesystemSetStatusFlags(firstThread, a, DescriptionFlags::Append), "first append flag");
	okay(process.developmentFilesystemSetStatusFlags(secondThread, b, DescriptionFlags::Append), "second append flag");
	std::array<CountedWriteOutcome, 12> outcomesA, outcomesB; const auto bytesA = bytes("AAAAAAAA"), bytesB = bytes("BBBBBBBB");
	together([&] { for (auto& value : outcomesA) value = process.developmentFilesystemWriteSequential(firstThread, a, bytesA); },
		[&] { for (auto& value : outcomesB) value = process.developmentFilesystemWriteSequential(secondThread, b, bytesB); });
	std::vector<uint64_t> offsets; bool outcomesOkay = true;
	for (const auto* outcomes : {&outcomesA, &outcomesB}) for (const auto& value : *outcomes) {
		outcomesOkay &= confirmed(value, 8, value.startOffset); offsets.push_back(value.startOffset);
	}
	std::sort(offsets.begin(), offsets.end());
	for (size_t i = 0; i < offsets.size(); ++i) outcomesOkay &= offsets[i] == i * 8;
	std::string actual = nativeRead(fixture.root.fd(), "append"); unsigned as = 0, bs = 0; bool completeRecords = actual.size() == 192;
	for (size_t i = 0; i + 8 <= actual.size(); i += 8) {
		auto value = actual.substr(i, 8); if (value == "AAAAAAAA") ++as; else if (value == "BBBBBBBB") ++bs; else completeRecords = false;
	}
	check(outcomesOkay && completeRecords && as == 12 && bs == 12,
		"independent alias appenders select nonoverlapping EOF ranges and preserve complete records");
	check(description(process, firstThread, a).offset == outcomesA.back().startOffset + 8 &&
		description(process, secondThread, b).offset == outcomesB.back().startOffset + 8,
		"each independent appender remembers its own last resulting offset");
	RecordedReference root, target; okay(authority.root(root), "truncate root");
	okay(authority.open(root, "append", credentials(), DataAccess::Write, target), "truncate retained grant");
	NativeGate gate; writeGate = &gate; CountedWriteOutcome appendOutcome; int truncateResult = 99; std::atomic<bool> truncating{false};
	std::thread appender([&] { appendOutcome = process.developmentFilesystemWriteSequential(firstThread, a, bytes("END")); });
	gate.wait();
	std::thread truncator([&] { truncating = true; truncateResult = authority.truncate(target, credentials(), 1); });
	while (!truncating.load()) std::this_thread::yield();
	gate.release(); appender.join(); truncator.join();
	check(confirmed(appendOutcome, 3, 192) && truncateResult == 0 && nativeStat(fixture.root.fd(), "append").st_size == 1 &&
		description(process, firstThread, a).offset == 195,
		"managed truncate waits for an admitted append and does not clamp its completed description cursor");
	root.reset(); target.reset();
	closeHandle(process, firstThread, a); closeHandle(process, secondThread, b);
	okay(process.detachDevelopmentFilesystem(), "concurrency detach"); okay(authority.close(), "concurrency close");
}

void ownershipAndAdmission(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "description-ownership"); fixture.file("file", "abcdef");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "ownership authority");
	Task task; Process process(&task.value); auto thread = process.addThread(), other = process.addThread(2, 12);
	okay(process.attachDevelopmentFilesystem(context(authority), 0022, 2), "ownership attachment");
	for (int allocation : {0, 1}) {
		const std::string name = allocation ? "no-control" : "no-owner"; DevelopmentHandle output{9, 8, 7}, prior = output;
		allocationFailureObserved = false; failAllocationCountdown = allocation;
		int result = process.developmentFilesystemCreate(thread, name, 0600, DataAccess::ReadWrite, false, output);
		failAllocationCountdown = -1; struct stat state{};
		check(result == -ENOMEM && allocationFailureObserved && same(output, prior) && authority.state() == ComponentState::ActiveDevelopment &&
			fstatat(fixture.root.fd(), name.c_str(), &state, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT,
			allocation ? "description control-block allocation is prepared before creation mutation" :
			"description object allocation is prepared before creation mutation");
	}
	DevelopmentHandle created, handle;
	okay(process.developmentFilesystemCreate(thread, "created", 0600, DataAccess::ReadWrite, false, created), "create with prepared description");
	check(description(process, thread, created).offset == 0 && confirmed(process.developmentFilesystemWriteSequential(thread, created, bytes("ok")), 2, 0) &&
		nativeRead(fixture.root.fd(), "created") == "ok", "successful exclusive creation publishes a usable prepared description");
	okay(process.developmentFilesystemOpen(thread, "file", DataAccess::ReadWrite, false, handle), "fill second handle slot");
	allocationFailureObserved = false; failAllocationCountdown = 0; DevelopmentHandle untouched{9, 9, 9};
	int result = process.developmentFilesystemCreate(thread, "no-slot", 0600, DataAccess::ReadWrite, false, untouched); failAllocationCountdown = -1;
	struct stat state{};
	check(result == -EMFILE && !allocationFailureObserved && untouched.serial == 9 &&
		fstatat(fixture.root.fd(), "no-slot", &state, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT,
		"exhausted Process table refuses before description allocation and native create");
	closeHandle(process, thread, created);
	NativeGate gate; readGate = &gate; std::vector<uint8_t> data; int inFlight = 99;
	std::thread reader([&] { inFlight = process.developmentFilesystemReadSequential(thread, handle, 3, data); });
	gate.wait();
	{ std::unique_lock lock(thread->_rwlock); thread->_dead = true; }
	closeHandle(process, other, handle);
	std::vector<uint8_t> sentinel = bytes("sentinel");
	check(process.developmentFilesystemReadSequential(other, handle, 1, sentinel) == -EBADF && sentinel == bytes("sentinel") &&
		process.detachDevelopmentFilesystem() == -EBUSY, "close invalidates new lookup while an admitted description operation retains its session");
	gate.release(); reader.join();
	check(inFlight == 0 && data == bytes("abc"), "an admitted sequential read completes after Thread death and last-entry close");
	{ std::unique_lock lock(thread->_rwlock); thread->_dead = false; }
	okay(process.detachDevelopmentFilesystem(), "in-flight completion detach");
	okay(process.attachDevelopmentFilesystem(context(authority), 0022, 2), "fresh ownership attachment");
	auto refused = process.developmentFilesystemWriteSequential(other, handle, bytes("x"));
	check(refused.error == -EBADF && refused.transferred == 0 && !refused.nativeAttempted && !refused.authorityState,
		"stale attachment handle refuses before any counted authority operation");
	okay(process.developmentFilesystemOpen(thread, "file", DataAccess::ReadWrite, false, handle), "new lifetime handle");
	{ std::unique_lock lock(thread->_rwlock); thread->_dead = true; }
	uint64_t position = 777; bool flag = true; OpenDescriptionStatus statusValue{777, DataAccess::Write, DescriptionFlags::Append};
	refused = process.developmentFilesystemWriteSequential(thread, handle, bytes("x"));
	check(refused.error == -ESRCH && !refused.authorityState && !refused.nativeAttempted &&
		process.developmentFilesystemReadSequential(thread, handle, 1, sentinel) == -ESRCH &&
		process.developmentFilesystemSeek(thread, handle, 0, SeekOrigin::Begin, position) == -ESRCH && position == 777 &&
		process.developmentFilesystemDescriptionStatus(thread, handle, statusValue) == -ESRCH && statusValue.offset == 777 &&
		process.developmentFilesystemSetStatusFlags(thread, handle, DescriptionFlags::Append) == -ESRCH &&
		process.developmentFilesystemGetCloseOnExec(thread, handle, flag) == -ESRCH && flag &&
		process.developmentFilesystemSetCloseOnExec(thread, handle, false) == -ESRCH,
		"all new Process operations reject a retained dead Thread despite unchanged map ownership");
	closeHandle(process, other, handle);
	{ std::unique_lock lock(thread->_rwlock); thread->_dead = false; }
	NativeGate createGate; nativeGate = &createGate; DevelopmentHandle published{9, 8, 7}, prior = published; int creation = 99;
	std::thread creator([&] { creation = process.developmentFilesystemCreate(thread, "late", 0600, DataAccess::ReadWrite, false, published); });
	createGate.wait();
	{ std::unique_lock lock(thread->_rwlock); thread->_dead = true; }
	createGate.release(); creator.join();
	check(creation == -ESRCH && same(published, prior) && nativeStat(fixture.root.fd(), "late").st_size == 0 && authority.state() == ComponentState::ActiveDevelopment,
		"late Thread death refuses description publication without claiming committed creation was rolled back");
	okay(process.developmentFilesystemOpen(other, "late", DataAccess::ReadWrite, false, handle), "open committed late create");
	{ std::unique_lock lock(process._rwlock); process._pendingExecAttempts.emplace(1, nullptr); }
	refused = process.developmentFilesystemWriteSequential(other, handle, bytes("x")); position = 777;
	check(refused.error == -EBUSY && !refused.authorityState && !refused.nativeAttempted &&
		process.developmentFilesystemSeek(other, handle, 0, SeekOrigin::Begin, position) == -EBUSY && position == 777,
		"pending exec still refuses development data and seek admission");
	{ std::unique_lock lock(process._rwlock); process._pendingExecAttempts.clear(); }
	closeHandle(process, other, handle); okay(process.detachDevelopmentFilesystem(), "ownership detach"); okay(authority.close(), "ownership close");
}

void typedReadonly(const std::string& base, const std::string& generationPath, const std::string& identifier, NativeHandleProfile profile) {
	Fixture fixture(base, "description-published-readonly");
	FD generation(open(generationPath.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
	require(generation.fd() >= 0, "actual readonly publisher directory");
	PublishedGeneration image; okay(PublishedGeneration::readDevelopmentAt(generation.fd(), identifier, image), "typed readonly input");
	FilesystemAuthority authority; auto config = volume(true); config.handleProfile = profile;
	okay(FilesystemAuthority::seedDevelopmentGeneration(image, fixture.stage.fd(), fixture.store.fd(), config.volume, profile, {}, authority), "typed readonly authority");
	const ReadonlyGuestStatPolicy policy{ReadonlyGuestStatSource::BackingObservation, 0, 57};
	okay(authority.bindReadonlyGuestDevice(301, policy), "typed readonly reporting device and policy");
	Task task(124, 457); Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "typed readonly attachment");
	DevelopmentHandle handle; okay(process.developmentFilesystemOpen(thread, "/bin/tool", DataAccess::Read, false, handle), "typed readonly open");
	RecordedStatus pathStatus{}, descriptorStatus{}, rootStatus{};
	okay(process.developmentFilesystemPathStatus(thread, "/bin/tool", PathFinalSymlink::Follow, pathStatus), "typed path metadata");
	okay(process.developmentFilesystemStatus(thread, handle, descriptorStatus), "typed descriptor metadata");
	okay(process.developmentFilesystemPathStatus(thread, "/", PathFinalSymlink::Follow, rootStatus), "typed volume root metadata");
	check(pathStatus.key == descriptorStatus.key && pathStatus.readOnlyGuestIdentity &&
		descriptorStatus.readOnlyGuestIdentity && rootStatus.readOnlyGuestIdentity &&
		pathStatus.readOnlyGuestIdentity->device == 301 &&
		descriptorStatus.readOnlyGuestIdentity->device == rootStatus.readOnlyGuestIdentity->device &&
		pathStatus.readOnlyGuestIdentity->fileId == descriptorStatus.readOnlyGuestIdentity->fileId &&
		pathStatus.readOnlyGuestIdentity->fileId != rootStatus.readOnlyGuestIdentity->fileId,
		"typed installed generation joins path, open descriptor and volume root through one device identity");
	check(authority.bindReadonlyGuestDevice(302) == -EBUSY &&
		process.developmentFilesystemPathStatus(thread, "/bin/tool", PathFinalSymlink::Follow, pathStatus) == 0 &&
		pathStatus.readOnlyGuestIdentity && pathStatus.readOnlyGuestIdentity->device == 301,
		"attached path and descriptor identity cannot be reassigned");
	darling_recorded_regular_stat pathValues{}, descriptorValues{};
	okay(recordedRegularStat(pathStatus, pathValues), "project path reporting tuple");
	okay(recordedRegularStat(descriptorStatus, descriptorValues), "project descriptor reporting tuple");
	check(pathValues.device == 301 && pathValues.device == descriptorValues.device &&
		pathValues.inode == descriptorValues.inode && pathValues.links == pathStatus.logicalLinks &&
		pathValues.uid == pathStatus.metadata.uid && pathValues.gid == pathStatus.metadata.gid &&
		pathValues.permissions == pathStatus.metadata.mode && pathValues.size == pathStatus.nativeSize &&
		pathValues.generation == 57 && pathValues.flags == 0 &&
		pathValues.blocks512 == static_cast<uint64_t>(pathStatus.backing->allocatedBlocks512) &&
		pathValues.modification.seconds == pathStatus.backing->modificationTime.seconds &&
		(pathValues.present & DARLING_RECORDED_STAT_BASE) == DARLING_RECORDED_STAT_BASE,
		"actual installed object produces one shared stat tuple with recorded owner and explicit policy");
	FD subject(openat(generation.fd(), "tree/bin/tool", O_PATH | O_NOFOLLOW | O_CLOEXEC));
	require(subject.fd() >= 0, "independent native birth observation subject");
	struct statx birth{};
	const int query = syscall(SYS_statx, subject.fd(), "", AT_EMPTY_PATH, STATX_BTIME, &birth);
	const bool present = query == 0 && (birth.stx_mask & STATX_BTIME);
	check(bool(pathValues.present & DARLING_RECORDED_STAT_BIRTH) == present &&
		(!present || (pathValues.birth.seconds == birth.stx_btime.tv_sec &&
			pathValues.birth.nanoseconds == static_cast<int32_t>(birth.stx_btime.tv_nsec))),
		"shared tuple reports birth only when held native subject supplies it");
	auto absent = pathStatus; absent.backing->birthTime.reset(); absent.backing->birthStatus = -ENODATA;
	darling_recorded_regular_stat missing{};
	check(recordedRegularStat(absent, missing) == 0 && missing.present == DARLING_RECORDED_STAT_BASE,
		"explicit unavailable birth remains absent for the checked wide projector");
	auto malformed = pathStatus; malformed.backing->modificationTime.nanoseconds = 1000000000;
	const auto preserved = pathValues;
	check(recordedRegularStat(malformed, pathValues) == -EINVAL && pathValues.inode == preserved.inode &&
		pathValues.present == preserved.present && pathValues.modification.nanoseconds == preserved.modification.nanoseconds &&
		recordedRegularStat(rootStatus, pathValues) == -EOPNOTSUPP,
		"malformed or nonregular status refuses without publishing replacement fields");
	auto noPolicyDirectory = rootStatus; noPolicyDirectory.readOnlyGuestStatPolicy.reset();
	darling_recorded_path_stat typedRefusal{}; typedRefusal.kind = 93;
	check(recordedPathStat(noPolicyDirectory, typedRefusal, true) == -EOPNOTSUPP && typedRefusal.kind == 93 &&
		recordedPathStat(noPolicyDirectory, typedRefusal) == -ENODATA && typedRefusal.kind == 93,
		"regular-only kind refusal precedes missing reporting policy while typed status reports missing fields");
	std::vector<uint8_t> data;
	okay(process.developmentFilesystemReadSequential(thread, handle, 5, data), "typed sequential read");
	check(data == bytes("fixed") && description(process, thread, handle).offset == 5, "typed readonly generation supplies actual bytes through a regular description");
	seek(process, thread, handle, -6, SeekOrigin::End);
	okay(process.developmentFilesystemReadSequential(thread, handle, 20, data), "typed EOF read");
	check(data == bytes("bytes\n"), "typed readonly description can seek against the actual installed file size");
	auto result = process.developmentFilesystemWriteSequential(thread, handle, bytes("x"));
	DevelopmentHandle untouched{9, 9, 9}, prior = untouched;
	check(result.error == -EBADF && result.transferred == 0 && !result.nativeAttempted &&
		process.developmentFilesystemOpen(thread, "/bin/tool", DataAccess::Write, false, untouched) == -EROFS &&
		process.developmentFilesystemCreate(thread, "/bin/new", 0755, DataAccess::Write, false, untouched) == -EROFS && same(untouched, prior),
		"readonly publication supplies no writable grant or creation path");
	closeHandle(process, thread, handle); okay(process.detachDevelopmentFilesystem(), "typed readonly detach"); okay(authority.close(), "typed readonly close");
	check(image.revalidate() == 0 && FilesystemAuthority::productionActivationStatus() == -EOPNOTSUPP,
		"description operations preserve typed input and keep production activation unavailable");
}
}

int main(int argc, char** argv) {
	alarm(60);
	if (argc != 4) return 2;
	const size_t baseline = descriptors();
	try {
		pathNativePrerequisite(argv[1]);
		FilesystemAuthority absent;
		auto unavailable = absent.writeCounted({}, credentials(), 0, WritePlacement::Offset, bytes("x"));
		check(unavailable.error == -EBADF && unavailable.requested == 1 && unavailable.transferred == 0 &&
			!unavailable.nativeAttempted && !unavailable.offsetSelected && unavailable.authorityState == ComponentState::Closed,
			"unavailable authority reports a complete no-operation counted outcome");
		mountedDescriptions(argv[1]);
		for (auto profile : {NativeHandleProfile::Export, NativeHandleProfile::IdentityOnly}) {
			auto config = volume(); config.handleProfile = profile;
			descriptionSemantics(argv[1], config); seekBounds(argv[1], config); shortTransfers(argv[1], config);
			preparedReads(argv[1], config); preparedReadConcurrency(argv[1], config);
			refusedReadSubmission(argv[1], config); countedReadDelivery(argv[1], config);
			streamingReadDelivery(argv[1], config);
			preparedDirectories(argv[1], config); refusedDirectorySubmission(argv[1], config); countedDirectoryDelivery(argv[1], config);
			revisionOverflow(argv[1], config); writeFailures(argv[1], config); placementFailureCursors(argv[1], config);
			currentWriterAndBounds(argv[1], config); concurrency(argv[1], config);
			ownershipAndAdmission(argv[1], config); typedReadonly(argv[1], argv[2], argv[3], profile);
		}
	} catch (const std::exception& error) {
		std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1;
	}
	check(lockedAllocations == 0, "no description operation allocates under the task credential lock");
	check(lockedNativeCalls == 0, "real identity and data operations run outside Process Thread and task locks");
	check(lockedReleases == 0, "native descriptor and task retirement remains outside native admission locks");
	check(lockedWaits == 0, "task credential waits retain no native admission lock");
	check(nativeAppendFlags == 0, "managed append never changes retained native FD O_APPEND state");
	check(descriptors() == baseline, "all description and fixture descriptors return to the initial native count");
	return finish("open_file_description");
}
