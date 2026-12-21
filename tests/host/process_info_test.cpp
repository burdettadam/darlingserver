// Exercises the production Process snapshot and RPC bodies, with real task
// credential locking and controlled replacement/exit boundaries. No guest or
// native process credentials are changed by this host control.
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/rpc.h>
#include <darlingserver/rpc-supplement.h>
#include <darlingserver/utility.hpp>
#include <darlingserver/process-lifetime.hpp>
#include <darlingserver/credential-projection.hpp>
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <thread>
#include <vector>
#include <unistd.h>
#include <poll.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <fcntl.h>

const security_token_t KERNEL_SECURITY_TOKEN = {{0, 1}};
const audit_token_t KERNEL_AUDIT_TOKEN = {{0}};

namespace DarlingServer {
struct Process {
	mutable std::shared_mutex _rwlock;
	dtape_task_t* _dtapeTask;
	std::shared_ptr<FD> _pidfd;
	std::shared_ptr<FD> lifetimeWriter;
	bool _dead = false;
	std::vector<uint32_t> _groups;
	uint64_t identity = 7;
	bool bit64 = true;
	int copyError = 0;
	unsigned writes = 0;
	explicit Process(dtape_task_t* task = nullptr): _dtapeTask(task) {
		int descriptors[2];
		if (pipe(descriptors)) std::abort();
		_pidfd = std::make_shared<FD>(descriptors[0]);
		lifetimeWriter = std::make_shared<FD>(descriptors[1]);
	}
	int credentialSnapshot(dserver_process_info_t&);
	uint64_t eternalID() const { return identity; }
	bool is64Bit() const { return bit64; }
	bool isDead() const { std::shared_lock lock(_rwlock); return _dead; }
	bool writeMemory(uintptr_t address, const void* bytes, size_t size, int* error) {
		++writes;
		*error = copyError;
		if (copyError) return false;
		std::memcpy(reinterpret_cast<void*>(address), bytes, size);
		return true;
	}
};
struct Thread {
	std::shared_ptr<Process> owner;
	std::shared_ptr<Process> process() { return owner; }
};
struct Registry {
	std::map<int, std::shared_ptr<Process>> targets;
	unsigned lookups = 0;
	std::optional<std::shared_ptr<Process>> lookupEntryByNSID(int pid) {
		++lookups;
		auto found = targets.find(pid);
		if (found == targets.end()) return {};
		return found->second;
	}
};
static Registry registry;
static Registry& processRegistry() { return registry; }
struct Call {
	struct ProcessInfo {
		std::weak_ptr<Thread> _thread;
		decltype(dserver_rpc_call_process_info_t{}.body) _body{};
		int code = 1;
		unsigned replies = 0;
		void _sendReply(int value) { code = value; ++replies; }
		void processCall();
	};
};
}

static_assert(sizeof(dserver_process_info_t) == 104, "shared snapshot layout");
static_assert(dserver_callnum_credentials == 118 && dserver_callnum_credential_taint == 119 &&
	dserver_callnum_process_info == 120, "append the process-info RPC without renumbering existing calls");

static std::mutex selectionMutex;
static std::condition_variable selectionChanged;
static dtape_task_t* selectedTask;
static DarlingServer::Process* observedProcess;
static bool finalReleaseUnlocked = true;

static void dtape_task_retain(dtape_task_t* task) {
	__atomic_add_fetch(&task->references, 1, __ATOMIC_RELAXED);
	{ std::lock_guard lock(selectionMutex); selectedTask = task; }
	selectionChanged.notify_one();
}
static void dtape_task_release(dtape_task_t* task) {
	if (__atomic_sub_fetch(&task->references, 1, __ATOMIC_RELAXED) == 0 && observedProcess) {
		bool unlocked = false;
		std::thread probe([&] {
			unlocked = observedProcess->_rwlock.try_lock();
			if (unlocked) observedProcess->_rwlock.unlock();
		});
		probe.join();
		finalReleaseUnlocked &= unlocked;
	}
}
extern "C" void dtape_sq_task_tokens_changed(dtape_task_t* task) {
	// Production notification also takes the task lock. The error-checking
	// fixture catches publication attempted before that lock is released.
	task_lock(&task->xnu_task);
	++task->notifications;
	task_unlock(&task->xnu_task);
}

#include PROCESS_INFO_SNAPSHOT_INC
#include PROCESS_INFO_CALL_INC

static unsigned checks, failures;
#define CHECK(condition, message) do { \
	bool ok = !!(condition); ++checks; if (!ok) ++failures; \
	std::printf("%s: %s\n", ok ? "PASS" : "FAIL", message); \
} while (0)

static void initTask(dtape_task_t& task, uint32_t generation) {
	std::memset(&task, 0, sizeof(task));
	pthread_mutexattr_t attributes;
	if (pthread_mutexattr_init(&attributes) ||
		pthread_mutexattr_settype(&attributes, PTHREAD_MUTEX_ERRORCHECK) ||
		pthread_mutex_init(&task.xnu_task.lock, &attributes)) std::abort();
	pthread_mutexattr_destroy(&attributes);
	task.references = 1;
	dtape_task_initialize_credentials(&task, nullptr);
	task.credentials = {generation, generation + 1, generation + 2,
		generation + 3, generation + 4, generation + 5};
}

static bool complete(const dserver_process_info_t& info, uint32_t generation) {
	return info.real_uid == generation && info.effective_uid == generation + 1 &&
		info.saved_uid == generation + 2 && info.real_gid == generation + 3 &&
		info.effective_gid == generation + 4 && info.saved_gid == generation + 5 &&
		info.group_count == 2 && info.groups[0] == generation + 6 && info.groups[1] == generation + 7;
}

static void testCredentialProjection() {
	dtape_task_t task;
	initTask(task, 501);
	const auto unchanged = task.credentials;
	const std::vector<uint32_t> installed = {21, 20, 21, UINT32_MAX - 1};
	uint32_t groups[] = {99, 99, 99, 99, 99};
	dtape_credentials_t ids{};
	size_t count = 99;
	task_lock(&task.xnu_task);
	CHECK(!DarlingServer::copyCredentialProjectionLocked(&task, installed, ids,
		groups, 3, count) && count == 99 && ids.real_uid == 0 &&
		std::all_of(std::begin(groups), std::end(groups), [](uint32_t group) { return group == 99; }),
		"insufficient projection capacity leaves outputs unchanged");
	CHECK(DarlingServer::copyCredentialProjectionLocked(&task, installed, ids,
		groups, 5, count) && count == installed.size() &&
		std::equal(installed.begin(), installed.end(), groups) && groups[4] == 99 &&
		ids.real_uid == 501 && ids.effective_uid == 502 && ids.saved_uid == 503 &&
		ids.real_gid == 504 && ids.effective_gid == 505 && ids.saved_gid == 506,
		"projection preserves all IDs, group order, duplicates and unused slots");
	CHECK(DarlingServer::copyCredentialProjectionLocked(&task, {}, ids, groups, 5, count) &&
		count == 0 && groups[0] == installed[0], "empty groups do not overwrite output slots");
	task_unlock(&task.xnu_task);
	CHECK(!std::memcmp(&task.credentials, &unchanged, sizeof(unchanged)) &&
		task.notifications == 0 && !task.credentials_tainted,
		"projection leaves task credentials, notification and history unchanged");
	pthread_mutex_destroy(&task.xnu_task.lock);
}

static void testSnapshot() {
	dtape_task_t task;
	initTask(task, 501);
	DarlingServer::Process process{&task};
	process._groups = {507, 508};
	dserver_process_info_t info;
	std::memset(&info, 0xa5, sizeof(info));
	CHECK(process.credentialSnapshot(info) == 0 && complete(info, 501),
		"six distinct IDs and the installed group list describe the same target");
	CHECK(info.eternal_id == process.identity && info.is_64_bit == 1 && info.groups[15] == 0,
		"snapshot identity, bitness and unused fixed capacity are initialized");
	CHECK(task.references == 1 && task.notifications == 0,
		"read-only snapshots release their task reference without publishing changes");
	process._groups.clear();
	CHECK(process.credentialSnapshot(info) == 0 && info.group_count == 0 && info.groups[0] == 0,
		"an empty installed group list stays empty");
	process._groups.assign(DSERVER_GROUPS_MAX, UINT32_MAX - 1);
	CHECK(process.credentialSnapshot(info) == 0 && info.group_count == DSERVER_GROUPS_MAX &&
		info.groups[DSERVER_GROUPS_MAX - 1] == UINT32_MAX - 1,
		"the complete maximum group list and unsigned IDs are retained");
	dserver_process_info_t prior = info;
	process._groups.push_back(4);
	CHECK(process.credentialSnapshot(info) == -EOVERFLOW && !std::memcmp(&info, &prior, sizeof(info)),
		"over-capacity state is rejected without a truncated success or modified output");
	process._groups.clear();
	process._dead = true;
	CHECK(process.credentialSnapshot(info) == -ESRCH && !std::memcmp(&info, &prior, sizeof(info)),
		"dead processes do not return stale state");
	process._dead = false;
	process._dtapeTask = nullptr;
	CHECK(process.credentialSnapshot(info) == -ESRCH && !std::memcmp(&info, &prior, sizeof(info)),
		"a missing current task does not return initialized-looking credentials");
	pthread_mutex_destroy(&task.xnu_task.lock);
}

enum class Race { Replace, Death, Missing, Lifetime };
static void testRetry(Race race) {
	dtape_task_t original, replacement;
	initTask(original, 501);
	initTask(replacement, 701);
	DarlingServer::Process process{&original};
	process._groups = {507, 508};
	observedProcess = &process;
	{ std::lock_guard lock(selectionMutex); selectedTask = nullptr; }
	dserver_process_info_t info;
	std::memset(&info, 0xa5, sizeof(info));
	dserver_process_info_t prior = info;
	int result = 1;
	task_lock(&original.xnu_task);
	std::thread reader([&] { result = process.credentialSnapshot(info); });
	{
		std::unique_lock lock(selectionMutex);
		selectionChanged.wait(lock, [&] { return selectedTask == &original; });
	}
	{
		// This exclusive lock must remain available while the snapshot waits.
		std::unique_lock lock(process._rwlock);
		if (race == Race::Death) process._dead = true;
		else if (race == Race::Lifetime) process.lifetimeWriter.reset();
		else {
			process._dtapeTask = race == Race::Replace ? &replacement : nullptr;
			process._groups = {707, 708};
			process.bit64 = false;
			dtape_task_release(&original);
		}
	}
	task_unlock(&original.xnu_task);
	reader.join();
	if (race == Race::Replace) {
		CHECK(result == 0 && complete(info, 701) && !info.is_64_bit,
			"after waiting, the observer reselects current task and current groups");
	} else {
		CHECK(result == -ESRCH && !std::memcmp(&info, &prior, sizeof(info)),
			"exit or missing task during wait leaves the caller's output unchanged");
	}
	CHECK(original.references == ((race == Race::Death || race == Race::Lifetime) ? 1U : 0U) && replacement.references == 1 &&
		finalReleaseUnlocked, "retired task final release runs after the Process lock is released");
	observedProcess = nullptr;
	pthread_mutex_destroy(&original.xnu_task.lock);
	pthread_mutex_destroy(&replacement.xnu_task.lock);
}

static int lifetimeChild(int writer, int ready, int release) {
	char byte = 1;
	if (write(ready, &byte, 1) != 1) return 1;
	close(ready);
	ssize_t result;
	do { result = read(release, &byte, 1); } while (result < 0 && errno == EINTR);
	close(release);
	close(writer);
	return result == 1 ? 0 : 1;
}

static void testLifetimePipeExec(bool successfulExec) {
	dtape_task_t task;
	initTask(task, 501);
	DarlingServer::Process process{&task};
	process._groups = {507, 508};
	int ready[2], release[2];
	if (pipe(ready) || pipe(release)) std::abort();
	pid_t child = fork();
	if (child < 0) std::abort();
	if (child == 0) {
		close(ready[0]); close(release[1]);
		close(process._pidfd->fd());
		if (successfulExec) {
			std::string writer = std::to_string(process.lifetimeWriter->fd());
			std::string notify = std::to_string(ready[1]);
			std::string gate = std::to_string(release[0]);
			execl("/proc/self/exe", "process_info_test", "--lifetime-child", writer.c_str(), notify.c_str(), gate.c_str(), nullptr);
			_exit(1);
		}
		execl("/nonexistent/darling-process-info-child", "process_info_test", nullptr);
		if (errno != ENOENT) _exit(1);
		_exit(lifetimeChild(process.lifetimeWriter->fd(), ready[1], release[0]));
	}
	process.lifetimeWriter.reset();
	close(ready[1]); close(release[0]);
	char byte = 0;
	ssize_t received;
	do { received = read(ready[0], &byte, 1); } while (received < 0 && errno == EINTR);
	close(ready[0]);
	dserver_process_info_t info;
	CHECK(received == 1 && process.credentialSnapshot(info) == 0 && complete(info, 501),
		successfulExec ? "a lifetime writer retained through exec keeps the target observable" :
		"failed exec leaves the lifetime source nonterminal");
	if (received == 1 && write(release[1], &byte, 1) != 1) std::abort();
	close(release[1]);
	int status = 0;
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) std::abort();
	dserver_process_info_t prior = info;
	CHECK(!process._dead && process.credentialSnapshot(info) == -ESRCH &&
		!std::memcmp(&prior, &info, sizeof(info)),
		"lifetime-pipe hangup rejects a target before its death notification is processed");
	pthread_mutex_destroy(&task.xnu_task.lock);
}

static void testLifetimeSources() {
	dtape_task_t task;
	initTask(task, 501);
	DarlingServer::Process process{&task};
	process._groups = {507, 508};
	dserver_process_info_t info{};
	CHECK(process.credentialSnapshot(info) == 0, "a live lifetime source permits a snapshot");
	dserver_process_info_t prior = info;
	char byte = 1;
	if (write(process.lifetimeWriter->fd(), &byte, 1) != 1) std::abort();
	CHECK(process.credentialSnapshot(info) == -ESRCH && !process._dead &&
		!std::memcmp(&prior, &info, sizeof(info)),
		"readability uses the existing process monitor terminal rule without consuming data");
	if (read(process._pidfd->fd(), &byte, 1) != 1) std::abort();
	process._pidfd = std::make_shared<DarlingServer::FD>();
	CHECK(process.credentialSnapshot(info) == -ESRCH && !std::memcmp(&prior, &info, sizeof(info)),
		"an invalid lifetime descriptor cannot produce a successful snapshot");
	process._pidfd.reset();
	CHECK(process.credentialSnapshot(info) == -ESRCH && !std::memcmp(&prior, &info, sizeof(info)),
		"a missing lifetime source cannot produce a successful snapshot");

	int release[2];
	if (pipe(release)) std::abort();
	pid_t child = fork();
	if (child < 0) std::abort();
	if (child == 0) {
		close(release[1]);
		ssize_t result;
		do { result = read(release[0], &byte, 1); } while (result < 0 && errno == EINTR);
		_exit(result == 1 ? 0 : 1);
	}
	close(release[0]);
	int descriptor = syscall(SYS_pidfd_open, child, 0);
	CHECK(descriptor >= 0, "the host supplies a real pidfd for native lifetime controls");
	if (descriptor >= 0) {
		process._pidfd = std::make_shared<DarlingServer::FD>(descriptor);
		CHECK(process.credentialSnapshot(info) == 0 && complete(info, 501),
			"a live native pidfd permits the current Process snapshot");
	}
	if (write(release[1], &byte, 1) != 1) std::abort();
	close(release[1]);
	int status = 0;
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) std::abort();
	CHECK(descriptor >= 0 && !process._dead && process.credentialSnapshot(info) == -ESRCH &&
		!std::memcmp(&prior, &info, sizeof(info)),
		"native exit is observed even while the registered Process remains marked alive");
	pthread_mutex_destroy(&task.xnu_task.lock);
}

static void testConcurrentReplacement() {
	dtape_task_t first, second;
	initTask(first, 501);
	initTask(second, 701);
	DarlingServer::Process process{&first};
	process._groups = {507, 508};
	std::atomic<bool> start{false};
	bool coherent = true;
	std::thread writer([&] {
		while (!start.load()) std::this_thread::yield();
		for (unsigned i = 0; i < 2000; ++i) {
			std::unique_lock lock(process._rwlock);
			bool next = i & 1;
			process._dtapeTask = next ? &second : &first;
			process._groups = next ? std::vector<uint32_t>{707, 708} : std::vector<uint32_t>{507, 508};
		}
	});
	start.store(true);
	for (unsigned i = 0; i < 2000; ++i) {
		dserver_process_info_t info;
		coherent &= process.credentialSnapshot(info) == 0 && (complete(info, 501) || complete(info, 701));
	}
	writer.join();
	CHECK(coherent && first.references == 1 && second.references == 1,
		"concurrent task/group replacement never mixes two committed generations");
	pthread_mutex_destroy(&first.xnu_task.lock);
	pthread_mutex_destroy(&second.xnu_task.lock);
}

static void testConcurrentChanges() {
	dtape_task_t task;
	initTask(task, 501);
	dtape_task_uidgid(&task, 501, 20, nullptr, nullptr);
	DarlingServer::Process process{&task};
	process._groups = {21, 31};
	std::atomic<bool> start{false};
	std::thread credentials([&] {
		while (!start.load()) std::this_thread::yield();
		for (unsigned i = 0; i < 2000; ++i)
			dtape_task_uidgid(&task, (i & 1) ? 701 : 501, (i & 1) ? 30 : 20, nullptr, nullptr);
	});
	std::thread groups([&] {
		while (!start.load()) std::this_thread::yield();
		for (unsigned i = 0; i < 2000; ++i) {
			std::unique_lock lock(process._rwlock);
			process._groups = (i & 1) ? std::vector<uint32_t>{22, 32} : std::vector<uint32_t>{21, 31};
		}
	});
	bool coherent = true;
	start.store(true);
	for (unsigned i = 0; i < 2000; ++i) {
		dserver_process_info_t info;
		if (process.credentialSnapshot(info)) { coherent = false; continue; }
		bool first = info.real_uid == 501 && info.real_gid == 20;
		bool second = info.real_uid == 701 && info.real_gid == 30;
		// Separate credential/group operations may interleave, but neither
		// the six-ID tuple nor the installed group list may be torn.
		coherent &= (first || second) && info.real_uid == info.effective_uid &&
			info.real_uid == info.saved_uid && info.real_gid == info.effective_gid &&
			info.real_gid == info.saved_gid && info.group_count == 2 &&
			((info.groups[0] == 21 && info.groups[1] == 31) ||
			(info.groups[0] == 22 && info.groups[1] == 32));
	}
	credentials.join(); groups.join();
	CHECK(coherent && task.references == 1 && task.notifications > 1,
		"concurrent real credential writes and group updates yield complete current snapshots");
	pthread_mutex_destroy(&task.xnu_task.lock);
}

static void testRpc() {
	dtape_task_t sourceTask, targetTask;
	initTask(sourceTask, 101);
	initTask(targetTask, 501);
	auto caller = std::make_shared<DarlingServer::Process>(); caller->_dtapeTask = &sourceTask;
	auto target = std::make_shared<DarlingServer::Process>(); target->_dtapeTask = &targetTask;
	target->_groups = {507, 508}; target->identity = 19;
	auto thread = std::make_shared<DarlingServer::Thread>(); thread->owner = caller;
	DarlingServer::registry.targets = {{42, target}};
	DarlingServer::Call::ProcessInfo call;
	call._thread = thread;
	dserver_process_info_t info{};
	call._body = {42, DSERVER_PROCESS_INFO_ANY_ID, reinterpret_cast<uintptr_t>(&info), sizeof(info)};
	call.processCall();
	CHECK(call.code == 0 && complete(info, 501) && info.eternal_id == 19,
		"RPC resolves target guest PID without substituting caller credentials");
	call._body.expected_eternal_id = 19;
	call.processCall();
	CHECK(call.code == 0, "a follow-up read accepts the same registered identity");
	unsigned writes = caller->writes;
	call._body.expected_eternal_id = 18;
	call.processCall();
	CHECK(call.code == -ESRCH && caller->writes == writes,
		"reused PID with a different eternal identity cannot fill the requested output");
	call._body.expected_eternal_id = DSERVER_PROCESS_INFO_ANY_ID;
	call._body.id = 43;
	call.processCall();
	CHECK(call.code == -ESRCH && caller->writes == writes, "unknown or outside-registry targets fail");
	call._body.id = 42;
	target->_dead = true;
	call.processCall();
	CHECK(call.code == -ESRCH && caller->writes == writes, "a retained dead target cannot publish a snapshot");
	target->_dead = false;
	call._body.size--;
	call.processCall();
	CHECK(call.code == -EINVAL && caller->writes == writes, "wrong transport size does not partially copy");
	call._body.size++;
	call._body.info = 0;
	call.processCall();
	CHECK(call.code == -EFAULT && caller->writes == writes, "null output is rejected");
	call._body.info = reinterpret_cast<uintptr_t>(&info);
	caller->copyError = EACCES;
	call.processCall();
	CHECK(call.code == -EACCES, "existing memory-copy denial is propagated");
	caller->_dead = true;
	unsigned lookups = DarlingServer::registry.lookups;
	call.processCall();
	CHECK(call.code == -ESRCH && DarlingServer::registry.lookups == lookups,
		"dead callers cannot initiate target lookup");
	call._thread.reset();
	call.processCall();
	CHECK(call.code == -ESRCH, "missing authenticated caller thread is rejected");
	CHECK(call.replies == 10 && sourceTask.references == 1 && targetTask.references == 1,
		"every RPC path replies once and leaves task lifetime balanced");
	DarlingServer::registry.targets.clear();
	pthread_mutex_destroy(&sourceTask.xnu_task.lock);
	pthread_mutex_destroy(&targetTask.xnu_task.lock);
}

int main(int argc, char** argv) {
	if (argc == 5 && !std::strcmp(argv[1], "--lifetime-child"))
		return lifetimeChild(std::atoi(argv[2]), std::atoi(argv[3]), std::atoi(argv[4]));
	alarm(20);
	testCredentialProjection();
	testSnapshot();
	testRetry(Race::Replace);
	testRetry(Race::Death);
	testRetry(Race::Missing);
	testRetry(Race::Lifetime);
	testConcurrentReplacement();
	testConcurrentChanges();
	testLifetimeSources();
	testLifetimePipeExec(true);
	testLifetimePipeExec(false);
	testRpc();
	std::printf("%u process-info checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
