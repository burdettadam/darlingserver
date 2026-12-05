#include <darlingserver/process.hpp>
#include <darlingserver/image-generation.hpp>
#include "filesystem_path_support.hpp"
#include <condition_variable>
#include <chrono>
#include <limits>
#include <csignal>
#include <dirent.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <thread>

using namespace DarlingServer;
using namespace ComponentTest;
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
static std::atomic<unsigned> nativeAppendFlags{0};
static thread_local ssize_t writeCap = -1, readCap = -1;
static thread_local int writeError, writeInterruptions;
static thread_local bool zeroWrite, allocateAfterWrite;
static thread_local unsigned writeCalls, forwardedWrites;
extern "C" ssize_t __real_pwrite(int, const void*, size_t, off_t);
extern "C" ssize_t __wrap_pwrite(int descriptor, const void* data, size_t size, off_t offset) {
	if (processLockDepth || threadLockDepth || credentialLockDepth) ++lockedNativeCalls;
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
	if (auto gate = readGate.exchange(nullptr)) gate->enter();
	if (readCap >= 0) size = std::min(size, static_cast<size_t>(readCap));
	return __real_pread(descriptor, data, size, offset);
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

void countedReadCommit(const std::string& base, ComponentVolume config) {
	Fixture fixture(base, "counted-read-commit"); fixture.file("file", "abcdefgh");
	FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "counted read authority");
	Task task; Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "counted read attachment");
	DevelopmentHandle first, duplicate;
	okay(process.developmentFilesystemOpen(thread, "file", DataAccess::Read, true, first), "counted read description");
	okay(process.developmentFilesystemDuplicate(thread, first, duplicate), "counted read alias");
	const long page = sysconf(_SC_PAGESIZE);
	require(page > 0 && page <= 1024 * 1024, "bounded native delivery page");
	auto* destination = static_cast<uint8_t*>(mmap(nullptr, 2 * page, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
	require(destination != MAP_FAILED && mprotect(destination + page, page, PROT_NONE) == 0,
		"native inaccessible delivery page");
	const bool nativeDelivery = std::getenv("OPEN_DESCRIPTION_COUNTED_NATIVE") != nullptr;
	std::printf("Counted read delivery source: %s\n", nativeDelivery ?
		"native process_vm_writev" : "explicit component counts and bounded local copy");
	if (nativeDelivery) {
		uint8_t source = 0x5a;
		struct iovec local{&source, 1}, remote{destination, 1};
		if (process_vm_writev(getpid(), &local, 1, &remote, 1, 0) != 1) {
			std::fprintf(stderr, "BLOCKED: native counted delivery requires process_vm_writev: %s\n", strerror(errno));
			std::exit(2);
		}
	}
	auto copy = [&](uint8_t* target, size_t available, const std::vector<uint8_t>& data) -> long {
		if (data.empty()) return 0;
		// Default controls provide explicit component delivery counts. The
		// opt-in run uses the actual native copy and page fault boundary.
		if (!nativeDelivery) {
			if (!available) return -EFAULT;
			size_t copied = std::min(available, data.size());
			memcpy(target, data.data(), copied);
			return static_cast<long>(copied);
		}
		struct iovec local{const_cast<uint8_t*>(data.data()), data.size()}, remote{target, data.size()};
		ssize_t copied = process_vm_writev(getpid(), &local, 1, &remote, 1, 0);
		return copied < 0 ? -errno : copied;
	};
	check(process.stagedCountedRead(thread, first, 8, [&](const auto& data) { return copy(destination + page, 0, data); }) == -EFAULT &&
		process.stagedCountedRead(thread, first, 8, [](const auto&) { return 0; }) == 0 &&
		description(process, thread, duplicate).offset == 0,
		"zero delivery abandons the staged read without moving an alias cursor");
	int repeated = 0;
	check(process.stagedCountedRead(thread, first, 8, [&](const auto& data) { return copy(destination + page - 3, 3, data); }, &repeated) == 3 &&
		std::string(reinterpret_cast<char*>(destination + page - 3), 3) == "abc" &&
		description(process, thread, duplicate).offset == 3 && repeated == -EINVAL,
		"positive short delivery commits exactly its prefix once to the shared cursor");
	check(process.stagedCountedRead(thread, duplicate, 8, [&](const auto& data) { return copy(destination, page, data); }) == 5 &&
		std::string(reinterpret_cast<char*>(destination), 5) == "defgh" && description(process, thread, first).offset == 8,
		"the next alias reads the remaining bytes from the committed short offset");
	check(process.stagedCountedRead(thread, first, 8, [&](const auto& data) { return copy(destination + page, 0, data); }) == 0 &&
		description(process, thread, duplicate).offset == 8,
		"EOF commits zero without accessing an invalid destination");
	seek(process, thread, first, 2);
	check(process.stagedCountedRead(thread, first, 0, [&](const auto& data) { return copy(destination + page, 0, data); }) == 0 &&
		description(process, thread, duplicate).offset == 2,
		"zero requested bytes commit zero without changing the selected offset");
	check(process.stagedCountedRead(thread, first, 2, [](const auto& data) { return static_cast<long>(data.size() + 1); }) == -EINVAL &&
		description(process, thread, duplicate).offset == 2,
		"an overcount is refused against the staged byte count without publishing a cursor");
	okay(process.stagedReadMutationRefusal(thread, first), "staged read rejects replacement or unprepared commit");
	check(description(process, thread, duplicate).offset == 2 && description(process, thread, first).flags == DescriptionFlags::None,
		"abandoned immutable read staging preserves both cursor and status flags");
	bool called = false;
	check(process.stagedCountedRead(thread, first, 1024 * 1024 + 1, [&](const auto&) { called = true; return 0; }) == -EFBIG &&
		!called && description(process, thread, first).offset == 2,
		"source refusal precedes delivery and preserves the original cursor");
	require(munmap(destination, 2 * page) == 0, "retire native delivery mapping");
	closeHandle(process, thread, duplicate); closeHandle(process, thread, first);
	okay(process.detachDevelopmentFilesystem(), "counted read detach"); okay(authority.close(), "counted read close");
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
	{ std::unique_lock lock(process._rwlock); process._pendingExecAttempts.emplace(1, 1); }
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
	Task task(124, 457); Process process(&task.value); auto thread = process.addThread();
	okay(process.attachDevelopmentFilesystem(context(authority), 0022), "typed readonly attachment");
	DevelopmentHandle handle; okay(process.developmentFilesystemOpen(thread, "/bin/tool", DataAccess::Read, false, handle), "typed readonly open");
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
		for (auto profile : {NativeHandleProfile::Export, NativeHandleProfile::IdentityOnly}) {
			auto config = volume(); config.handleProfile = profile;
			descriptionSemantics(argv[1], config); countedReadCommit(argv[1], config);
			seekBounds(argv[1], config); shortTransfers(argv[1], config);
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
