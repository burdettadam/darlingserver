#include <darlingserver/process.hpp>
#include <darlingserver/image-generation.hpp>
#include "filesystem_path_support.hpp"
#include <condition_variable>
#include <csignal>
#include <dirent.h>
#include <thread>

using namespace DarlingServer;
using namespace ComponentTest;
thread_local unsigned processLockDepth, threadLockDepth, credentialLockDepth;
std::atomic<unsigned> lockedAllocations{0}, lockedNativeCalls{0}, lockedReleases{0}, lockedWaits{0};
static thread_local bool failNextAllocation, allocationFailureObserved;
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
	okay(process.developmentFilesystemClearThreadDirectory(thread), "clear override");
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
			if (variant == 2) process._pendingExecAttempts.emplace(1, 0);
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
	check(FilesystemAuthority::productionActivationStatus() == -EOPNOTSUPP,
		"Process development join cannot activate a production guest filesystem");
	closeHandle(process, thread, handle); okay(process.detachDevelopmentFilesystem(), "typed detach");
	okay(authority.close(), "typed authority close");
	check(image.revalidate() == 0, "typed generation input remains unchanged");
}
}

int main(int argc, char** argv) {
	alarm(60);
	if (argc != 4) return 2;
	const size_t baseline = descriptors();
	try {
		pathNativePrerequisite(argv[1]);
		for (auto profile : {NativeHandleProfile::Export, NativeHandleProfile::IdentityOnly}) {
			auto config = volume(); config.handleProfile = profile;
			ordinary(argv[1], config); limitsAndIsolation(argv[1], config); coherentRetry(argv[1], config);
			publicationAndFailures(argv[1], config); retainedThreadLifetime(argv[1], config);
			typedReadonly(argv[1], argv[2], argv[3], profile);
		}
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
