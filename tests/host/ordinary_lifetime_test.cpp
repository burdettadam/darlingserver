// Actual registration guards, Registry, death, disposal and release bodies.
// Native resources/constructors, event delivery, resume and prepared dispatch
// are explicit stand-ins; other drivers cover native discovery and scheduling.
#include "../../internal-include/darlingserver/native-context-owners.hpp"
#include <darlingserver/exec-publication.hpp>
#include <condition_variable>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <shared_mutex>
#include <system_error>
#include <unordered_map>
#include <vector>
#include <sys/wait.h>
#include <unistd.h>
#include <darlingserver/registry.hpp>
#include <darlingserver/prepared-kernel-work.hpp>
#include <darlingserver/blocking-work.hpp>

static bool denyAllocation = false, refuseGeneral = false, failLog = false, failExit = false, failWake = false;
static bool inKernel = false, destructionUnlocked = true;
static unsigned releaseKind = 0; // 0 primary, 1 thread-owned task, 2 independent retain
static std::function<void()> beforeThreadPublication;
void* operator new(std::size_t size) {
	if (denyAllocation) throw std::bad_alloc();
	if (void* value = std::malloc(size ? size : 1)) return value;
	throw std::bad_alloc();
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, std::size_t) noexcept { std::free(value); }
static std::array<unsigned, 128> events;
static unsigned eventCount = 0;
enum { ChannelRetired = 1, SurfacesForgotten, ExitNotified, TaskDying, ThreadDying, ThreadReleased, TaskReleased };
static void record(unsigned event) { if (eventCount == events.size()) std::abort(); events[eventCount++] = event; }
static unsigned position(unsigned event) { for (unsigned i = 0; i < eventCount; ++i) if (events[i] == event) return i; return 999; }
struct LockProbe {
	std::shared_mutex* mutex;
	~LockProbe() {
		bool unlocked = mutex->try_lock();
		destructionUnlocked &= unlocked;
		if (unlocked) mutex->unlock();
	}
};
namespace DarlingServer { class Process; class Thread; }
struct dtape_task_t {
	DarlingServer::Process* context = nullptr;
	std::weak_ptr<DarlingServer::Process> owner;
	unsigned references = 1, primaryReleases = 0;
};
struct dtape_thread_t {
	DarlingServer::Thread* context = nullptr;
	std::weak_ptr<DarlingServer::Thread> owner;
	dtape_task_t* task = nullptr;
	unsigned references = 1, primaryReleases = 0;
};
using dserver_s2c_msgnum_t = int;
struct dtape_semaphore_t { bool alive = true; unsigned int wakes = 0; };
static std::shared_mutex* semaphoreReleaseLock = nullptr;
static std::array<dtape_task_t, 16> nativeTasks;
static std::array<dtape_thread_t, 32> nativeThreads;
static std::array<dtape_semaphore_t, 160> nativeSemaphores;
static unsigned tasksCreated = 0, threadsCreated = 0, semaphoresCreated = 0, semaphoresDestroyed = 0;
static dtape_task_t* dtape_task_create(DarlingServer::Process*);
static dtape_thread_t* dtape_thread_create(dtape_task_t*, uint64_t, void*);
static dtape_semaphore_t* dtape_semaphore_create(dtape_task_t*, int);
static void dtape_semaphore_destroy(dtape_semaphore_t*);
static void dtape_task_release(dtape_task_t*);
static void dtape_thread_release(dtape_thread_t*);
static void dtape_thread_inherit_debug_state(dtape_thread_t*) {}
static void dtape_semaphore_up(dtape_semaphore_t* semaphore) {
	if (!inKernel || !semaphore || !semaphore->alive) std::abort();
	++semaphore->wakes;
}
static void dtape_task_dying(dtape_task_t*) { record(TaskDying); }
static void dtape_thread_dying(dtape_thread_t*) { record(ThreadDying); }
static constexpr unsigned NOTE_EXIT = 1, NOTE_EXITSTATUS = 2;
struct Log {
	int endLog = 0;
	Log& info() { if (failLog) throw std::bad_alloc(); return *this; }
	Log& debug() { if (failLog) throw std::bad_alloc(); return *this; }
	template<class T> Log& operator<<(const T&) { return *this; }
	Log& operator<<(const char* text) {
		if (beforeThreadPublication && std::strcmp(text, "New thread created with ID ") == 0) {
			auto callback = std::move(beforeThreadPublication);
			beforeThreadPublication = {};
			callback();
		}
		return *this;
	}
};
static Log threadLog, processLog;
struct dtape_spawn_port_actions_t { int releases = 0; };
static void dtape_spawn_port_actions_destroy(dtape_spawn_port_actions_t* actions) {
	if (!inKernel) std::abort();
	++actions->releases;
}

namespace DarlingServer {
struct FD {};
struct Channel;
class RetainedImageMemory;
class ReplacementImageMemoryCapture;
namespace Filesystem { struct ReadableObject {}; class ProcessState; }
struct KernelAsyncRunner { std::unique_ptr<PreparedKernelWork> cleanup; };
struct StackPool {
	struct Stack { bool isValid() const { return false; } };
	void free(Stack&) { std::abort(); }
};
class Process: public std::enable_shared_from_this<Process> {
public:
	using ID = int; using NSID = int;
	enum class Architecture { Native };
	ID _pid; NSID _nspid; EternalID _eid = 0;
	std::shared_mutex _rwlock;
	bool _dead = false, _execReplacementReady = false;
	std::shared_ptr<BlockingCancellationDomain> _blockingImageLifetime = std::make_shared<BlockingCancellationDomain>();
	std::shared_ptr<BlockingCancellationDomain> _blockingImageDomain = std::make_shared<BlockingCancellationDomain>(_blockingImageLifetime);
	uint64_t _activeExecAttempt = 0;
	dtape_task_t* _dtapeTask = nullptr;
	NativeContextOwners<dtape_task_t, Process> _nativeTaskContexts;
	dtape_semaphore_t* _dtapeForkWaitSemaphore = nullptr;
	std::shared_ptr<Process> _selfReference;
	std::unique_ptr<PreparedKernelWork> _primaryRelease;
	std::unordered_map<uint64_t, std::weak_ptr<Thread>> _threads;
	std::unordered_map<uintptr_t, std::shared_ptr<Channel>> _kqchannels;
	std::unordered_map<uint64_t, std::shared_ptr<Filesystem::ReadableObject>> _pendingExecAttempts;
	std::shared_ptr<int> _ordinaryForks;
	std::unordered_map<uint64_t, int> _selectedForkChannels;
	void _retireSelectedForkChannels(uint64_t) noexcept {}
	std::shared_ptr<Filesystem::ReadableObject> _activeExecImage;
	std::shared_ptr<const ExecPublication> _execPublication;
	std::shared_ptr<Filesystem::ProcessState> _developmentFilesystem;
	std::shared_ptr<const RetainedImageMemory> _imageMemory;
	std::shared_ptr<ReplacementImageMemoryCapture> _replacementImageMemoryCapture;
	struct PreparedExec {
		std::shared_ptr<BlockingCancellationDomain> blockingDomain = std::make_shared<BlockingCancellationDomain>();
	};
	std::shared_ptr<PreparedExec> _preparedExec;
	std::shared_ptr<PreparedExec> _pendingSelectedExec, _activeSelectedExec, _publishedExec;
	LockProbe probe{&_rwlock};
	class PendingRegistration {
		friend class Process;
		std::shared_ptr<Process> _process;
		std::unique_ptr<PreparedKernelWork> _cleanup; // Historical guard shape only.
		bool _forkChild = false;
		NSID _forkParentNSID = 0;
		bool _initializationAttempted = false, _initializationComplete = false, _committed = false;
		void _rollback() noexcept;
	public:
		PendingRegistration() = default;
		PendingRegistration(PendingRegistration&&) noexcept = default;
		PendingRegistration& operator=(PendingRegistration&&) noexcept;
		~PendingRegistration();
		const std::shared_ptr<Process>& process() const { return _process; }
		void initialize(EternalID); void commit() noexcept;
	};
	Process(ID id, NSID nsid, Architecture, FD, bool, NSID): _pid(id), _nspid(nsid) {}
	~Process();
	static PendingRegistration prepare(ID, NSID, Architecture, FD = {}, bool = false, NSID = 0);
	void _initialize(bool, NSID) { _dtapeTask = dtape_task_create(this); _dtapeForkWaitSemaphore = dtape_semaphore_create(_dtapeTask, 0); }
	void _setEternalID(EternalID value) { _eid = value; }
	EternalID eternalID() const { return _eid; }
	ID id() const { return _pid; } NSID nsid() const { return _nspid; }
	void _closeMapsDescriptor() {} void _closeSmapsDescriptor() {}
	int _exitWaitStatus() const { return -1; }
	void _notifyListeningKqchannels(unsigned, int) { record(ExitNotified); if (failExit) throw 23; }
	void notifyDead(); void _dispose(dtape_task_t*); void _releasePrimaryResources();
	int* _discardSpawnExecOptionsLocked() { return nullptr; }
	static void dtape_spawn_port_actions_destroy(int*) { std::abort(); }
};
struct Channel {
	Process* owner;
	explicit Channel(Process* value): owner(value) {}
	~Channel() {
		bool unlocked = owner->_rwlock.try_lock();
		destructionUnlocked &= unlocked;
		if (unlocked) owner->_rwlock.unlock();
		record(ChannelRetired);
	}
};
class Thread: public std::enable_shared_from_this<Thread> {
public:
	using ID = int; using NSID = int;
	ID _tid; NSID _nstid; EternalID _eid = 0;
	std::shared_ptr<Process> _process;
	std::shared_mutex _rwlock;
	bool _registeredWithProcess = false, _dead = false, _terminating = false, _primaryReleasePrepared = false;
	BlockingWorkList _blockingWorks;
	bool _running = false, _deathNotificationPending = false, _releaseDeferred = false, _releaseScheduled = false;
	uintptr_t _cancelMarkedAddress = 0;
	std::shared_ptr<int> _activeCall;
	dtape_thread_t* _dtapeThread = nullptr;
	NativeContextOwners<dtape_thread_t, Thread> _nativeThreadContexts;
	dtape_semaphore_t *_s2cPerformSempahore = nullptr, *_s2cReplySempahore = nullptr;
	dtape_semaphore_t *_s2cInterruptEnterSemaphore = nullptr, *_s2cInterruptExitSemaphore = nullptr;
	std::shared_ptr<Thread> _selfReference;
	std::shared_ptr<KernelAsyncRunner> _kernelAsyncRunner;
	std::shared_ptr<struct ImpersonationWake> _impersonationWake;
	bool _impersonationWorkPending = false, _impersonationWakePosted = false;
	std::condition_variable_any _runningCondvar;
	std::unique_ptr<PreparedKernelWork> _primaryRelease;
	std::unique_ptr<PreparedKernelWork> _s2cDeathWake;
	StackPool::Stack _stack, _preparedStartupStack;
	static StackPool stackPool;
	LockProbe probe{&_rwlock};
	class PendingRegistration {
		friend class Thread;
		std::shared_ptr<Thread> _thread;
		std::unique_ptr<PreparedKernelWork> _cleanup; // Historical guard shape only.
		bool _initializationAttempted = false, _initializationComplete = false, _committed = false;
		void _rollback() noexcept;
	public:
		PendingRegistration() = default;
		PendingRegistration(PendingRegistration&&) noexcept = default;
		PendingRegistration& operator=(PendingRegistration&&) noexcept;
		~PendingRegistration();
		const std::shared_ptr<Thread>& thread() const { return _thread; }
		void initialize(EternalID); void commit() noexcept;
	};
	Thread(std::shared_ptr<Process> process, NSID nsid, void*): _tid(nsid), _nstid(nsid), _process(std::move(process)) {}
	~Thread() noexcept(false);
	static PendingRegistration prepare(std::shared_ptr<Process>, NSID, void* = nullptr);
	void _initialize(); void registerWithProcess();
	void _setEternalID(EternalID value) { _eid = value; }
	EternalID eternalID() const { return _eid; }
	ID id() const { return _tid; } NSID nsid() const { return _nstid; }
	void dropRpcRingLane() {}
	void notifyDead(); void _dispose(dtape_thread_t*); void _scheduleRelease(); void _releasePrimaryResources();
	struct PendingSpawnPorts { dtape_spawn_port_actions_t* actions; };
	std::optional<PendingSpawnPorts> _spawnPorts;
	dtape_spawn_port_actions_t* _takeSpawnPortsLocked();
	bool _s2cPin(bool); void _s2cUnpin(); void _s2cRetire(); void _s2cWakeForDeath();
	std::function<std::optional<Message>()> s2cOperation;
	std::optional<Message> _s2cPerform(Message&&, dserver_s2c_msgnum_t, size_t, int&, size_t = 0, bool = false);
	std::optional<Message> _s2cPerformPinned(Message&&, dserver_s2c_msgnum_t, size_t, int&, size_t, bool) {
		return s2cOperation();
	}
	size_t _s2cPins = 0; bool _s2cRetired = false;
	void resume() { if (failWake) throw std::bad_alloc(); }
	static std::unique_ptr<PreparedKernelWork> prepareKernelCleanup(std::function<void()> work) { return std::make_unique<PreparedKernelWork>(std::move(work)); }
	static void postKernelCleanup(std::unique_ptr<PreparedKernelWork>) noexcept;
	static void kernelAsync(std::function<void()>);
	static void drain();
};
StackPool Thread::stackPool;
static Registry<Process> processes;
static Registry<Thread> threads;
Registry<Process>& processRegistry() { return processes; }
Registry<Thread>& threadRegistry() { return threads; }
struct IOSurfaceRegistry {
	static IOSurfaceRegistry& sharedInstance() { static IOSurfaceRegistry instance; return instance; }
	void forgetProcess(int) { record(SurfacesForgotten); }
};
static std::array<std::unique_ptr<PreparedKernelWork>, 128> prepared;
static std::vector<std::function<void()>> general;
static unsigned posts = 0;
void Thread::postKernelCleanup(std::unique_ptr<PreparedKernelWork> work) noexcept {
	if (!work) return;
	for (auto& slot : prepared) if (!slot) { slot = std::move(work); ++posts; return; }
	std::terminate();
}
void Thread::kernelAsync(std::function<void()> work) {
	if (refuseGeneral) throw std::bad_alloc();
	general.push_back(std::move(work));
}
void Thread::drain() {
	inKernel = true;
	for (;;) {
		if (!general.empty()) { auto work = std::move(general.back()); general.pop_back(); work(); continue; }
		bool found = false;
		for (auto& slot : prepared) if (slot) {
			auto work = std::move(slot); work->_function(); found = true; break;
		}
		if (!found) break;
	}
	inKernel = false;
}
}
static dtape_task_t* dtape_task_create(DarlingServer::Process* process) {
	auto* task = &nativeTasks.at(tasksCreated++); task->context = process; task->owner = process->weak_from_this();
	if (task->owner.expired()) std::abort(); return task;
}
static dtape_thread_t* dtape_thread_create(dtape_task_t* task, uint64_t, void* context) {
	auto* owner = static_cast<DarlingServer::Thread*>(context);
	auto* thread = &nativeThreads.at(threadsCreated++);
	thread->context = owner; thread->owner = owner->weak_from_this(); thread->task = task;
	if (thread->owner.expired() || !task || !task->references) std::abort();
	++task->references; return thread;
}
static dtape_semaphore_t* dtape_semaphore_create(dtape_task_t*, int) { return &nativeSemaphores.at(semaphoresCreated++); }
static void dtape_semaphore_destroy(dtape_semaphore_t* semaphore) {
	if (semaphoreReleaseLock) {
		bool unlocked = semaphoreReleaseLock->try_lock();
		destructionUnlocked &= unlocked;
		if (unlocked) semaphoreReleaseLock->unlock();
	}
	if (!inKernel || !semaphore->alive) std::abort(); semaphore->alive = false; ++semaphoresDestroyed;
}
static void dtape_task_release(dtape_task_t* task) {
	if (!inKernel || !task || !task->references || task->owner.expired()) std::abort();
	if (!releaseKind) { ++task->primaryReleases; record(TaskReleased); }
	if (--task->references == 0) task->context->_dispose(task);
}
static void dtape_thread_release(dtape_thread_t* thread) {
	if (!inKernel || !thread || !thread->references || thread->owner.expired()) std::abort();
	if (!releaseKind) { ++thread->primaryReleases; record(ThreadReleased); }
	if (--thread->references == 0) {
		thread->context->_dispose(thread);
		auto previous = releaseKind; releaseKind = 1;
		dtape_task_release(thread->task); releaseKind = previous;
	}
}
#include ORDINARY_LIFETIME_INC

using namespace DarlingServer;
static std::shared_ptr<Process> registerProcess(Process::PendingRegistration& pending) {
	return processes.registerIfAbsent(10, [&] { pending = Process::prepare(10, 10, Process::Architecture::Native); return pending.process(); },
		[&](const auto&, EternalID id) { pending.initialize(id); });
}
static std::shared_ptr<Process> registerProcess() { Process::PendingRegistration pending; auto result = registerProcess(pending); pending.commit(); return result; }
static std::shared_ptr<Thread> registerThread(const std::shared_ptr<Process>& process, int tid, Thread::PendingRegistration& pending) {
	return threads.registerIfAbsent(tid, [&] { pending = Thread::prepare(process, tid); return pending.thread(); },
		[&](const auto&, EternalID id) { pending.initialize(id); });
}
static std::shared_ptr<Thread> registerThread(const std::shared_ptr<Process>& process, int tid) {
	Thread::PendingRegistration pending; auto result = registerThread(process, tid, pending); pending.commit(); return result;
}
template<class Native> static void releaseExtra(Native* native) {
	inKernel = true; releaseKind = 2;
	if constexpr (std::is_same_v<Native, dtape_task_t>) dtape_task_release(native); else dtape_thread_release(native);
	releaseKind = 0; inKernel = false;
}
template<class Operation> static int isolated(Operation operation) {
	std::fflush(nullptr); pid_t child = fork(); if (child < 0) return -1;
	if (!child) {
		alarm(4); std::set_terminate([] { std::_Exit(73); }); bool result = false;
		try { result = operation(); } catch (...) { denyAllocation = false; }
		std::_Exit(result ? 0 : 1);
	}
	int status; pid_t waited; do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
	int result = waited == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
	if (waited == child && WIFSIGNALED(status)) std::printf("ordinary lifetime child signal: %d\n", WTERMSIG(status));
	else if (result) std::printf("ordinary lifetime child outcome: %d\n", result);
	return result;
}
static unsigned checks = 0, failures = 0;
template<class Operation> static void check(Operation operation, const char* description) {
	bool passed = isolated(operation) == 0; ++checks; if (!passed) ++failures;
	std::printf("%s %s\n", passed ? "PASS" : "FAIL", description);
}
int main() {
	alarm(40);
	check([] {
		auto process = registerProcess(); auto first = registerThread(process, 11); auto second = registerThread(process, 12);
		process->_execPublication = std::make_shared<const ExecPublication>();
		std::weak_ptr<const ExecPublication> pendingImage = process->_execPublication;
		process->_publishedExec = std::make_shared<Process::PreparedExec>();
		std::weak_ptr<Process::PreparedExec> pendingPlan = process->_publishedExec;
		process->_kqchannels.emplace(1, std::make_shared<Channel>(process.get())); eventCount = 0;
		auto* task = process->_dtapeTask; auto* nativeFirst = first->_dtapeThread; auto* nativeSecond = second->_dtapeThread;
		++task->references; ++nativeFirst->references;
		std::weak_ptr<Process> processOwner = process; std::weak_ptr<Thread> firstOwner = first, secondOwner = second;
		denyAllocation = refuseGeneral = failLog = true;
		process->notifyDead(); process->notifyDead(); first->notifyDead();
		bool detached = pendingPlan.expired() && pendingImage.expired() && process->_threads.empty() && processes.size() == 0 && threads.size() == 0 && posts == 5;
		process.reset(); first.reset(); second.reset(); Thread::drain();
		bool retained = !processOwner.expired() && !firstOwner.expired() && secondOwner.expired() && nativeFirst->references == 1;
		releaseExtra(nativeFirst); releaseExtra(task); Thread::drain();
		denyAllocation = failLog = false;
		return detached && retained && processOwner.expired() && firstOwner.expired() && destructionUnlocked && semaphoresDestroyed == 9 &&
			task->primaryReleases == 1 && nativeFirst->primaryReleases == 1 && nativeSecond->primaryReleases == 1 &&
			position(ChannelRetired) < position(ExitNotified) && position(ExitNotified) < position(TaskDying) &&
			position(ThreadDying) < position(TaskDying) && position(ThreadDying) < position(ThreadReleased) && position(ThreadReleased) < position(TaskReleased);
	}, "prepared ordinary death notifies Threads before kernel-lane IPC teardown and releases each primary reference once under allocation and logging failure");
	check([] {
		auto process = registerProcess(); auto thread = registerThread(process, 11); auto* task = process->_dtapeTask; auto* native = thread->_dtapeThread;
		failExit = true; bool caught = false;
		try { process->notifyDead(); } catch (int value) { caught = value == 23; }
		failExit = false; thread.reset(); process.reset(); Thread::drain();
		return caught && task->primaryReleases == 1 && native->primaryReleases == 1 && task->references == 0 && native->references == 0 && processes.size() == 0 && threads.size() == 0;
	}, "a NOTE_EXIT delivery exception is preserved after native death and primary cleanup are attempted");
	check([] {
		auto process = registerProcess(); auto thread = registerThread(process, 11); auto* native = thread->_dtapeThread;
		thread->_activeCall = std::make_shared<int>(1); std::weak_ptr<Thread> owner = thread;
		failWake = denyAllocation = refuseGeneral = true; bool caught = false;
		try { thread->notifyDead(); } catch (const std::bad_alloc&) { caught = true; }
		thread.reset(); bool retained = !owner.expired() && native->references == 1 && native->primaryReleases == 0 && posts == 1;
		thread = owner.lock(); thread->_activeCall.reset(); thread->_terminating = true; thread->_scheduleRelease(); thread.reset(); Thread::drain();
		denyAllocation = false; process.reset();
		return caught && retained && native->primaryReleases == 1 && native->references == 0 && owner.expired();
	}, "an active-call wake failure still posts its prepared S2C wake and retains native ownership until modeled completion");
	check([] {
		auto process = registerProcess(); Thread::PendingRegistration pending; auto thread = registerThread(process, 11, pending);
		auto* native = thread->_dtapeThread; thread->_activeCall = std::make_shared<int>(1);
		failWake = true; bool caught = false;
		try { thread->notifyDead(); } catch (const std::bad_alloc&) { caught = true; }
		pending = Thread::PendingRegistration(); Thread::drain();
		bool retained = native->references == 1 && native->primaryReleases == 0 && thread->_activeCall && !thread->_terminating;
		if (!retained) return false;
		thread->_activeCall.reset(); thread->_terminating = true; thread->_scheduleRelease();
		std::weak_ptr<Thread> owner = thread; thread.reset(); Thread::drain(); process.reset();
		return caught && retained && native->primaryReleases == 1 && native->references == 0 && owner.expired();
	}, "rollback after published death leaves an active call's prepared primary release owned until modeled completion");
	for (bool commit : {false, true}) {
		check([commit] {
			Process::PendingRegistration pending; auto process = registerProcess(pending); auto* task = process->_dtapeTask; ++task->references;
			std::weak_ptr<Process> owner = process;
			process->notifyDead(); Thread::drain();
			if (commit) pending.commit();
			pending = Process::PendingRegistration(); process.reset(); Thread::drain();
			bool retained = task->references == 1 && task->primaryReleases == 1 && !owner.expired();
			if (!retained) return false;
			releaseExtra(task); Thread::drain(); return retained && owner.expired() && destructionUnlocked;
		}, commit ? "Process death after publication and before commit permits commit after semaphore retirement and preserves an extra native retain" :
			"Process rollback after published death cannot post a second primary release");
		check([commit] {
			auto process = registerProcess(); Thread::PendingRegistration pending; auto thread = registerThread(process, 11, pending); auto* native = thread->_dtapeThread;
			if (!commit) ++native->references;
			thread->notifyDead(); Thread::drain();
			if (commit) pending.commit();
			pending = Thread::PendingRegistration(); std::weak_ptr<Thread> owner = thread; thread.reset(); Thread::drain();
			bool correct = native->primaryReleases == 1 && (commit ? owner.expired() : !owner.expired());
			if (!correct) return false;
			if (!commit) releaseExtra(native);
			Thread::drain(); process.reset();
			return correct && native->references == 0 && owner.expired() && destructionUnlocked;
		}, commit ? "Thread death after publication and before commit permits commit after exact native disposal" :
			"Thread rollback after published death preserves the extra retain and does not release twice");
	}
	for (bool transferred : {false, true}) {
		check([transferred] {
			dtape_spawn_port_actions_t actions;
			auto process = registerProcess(); auto thread = registerThread(process, 11);
			thread->_spawnPorts = Thread::PendingSpawnPorts{&actions};
			if (transferred) {
				std::unique_lock lock(thread->_rwlock);
				if (thread->_takeSpawnPortsLocked() != &actions) return false;
			}
			denyAllocation = refuseGeneral = failLog = true;
			thread->notifyDead(); thread->notifyDead(); Thread::drain();
			bool correct = !thread->_spawnPorts && actions.releases == (transferred ? 0 : 1);
			process->notifyDead(); Thread::drain();
			return correct;
		}, transferred ? "Thread death leaves transferred spawn actions with the recipient" :
			"Thread death releases unclaimed spawn actions once in kernel cleanup");
	}
	check([] {
		auto process = registerProcess(); auto thread = registerThread(process, 11);
		auto* native = thread->_dtapeThread;
		std::array<dtape_semaphore_t*, 4> semaphores { thread->_s2cPerformSempahore,
			thread->_s2cReplySempahore, thread->_s2cInterruptEnterSemaphore, thread->_s2cInterruptExitSemaphore };
		if (!thread->_s2cPin(false) || !thread->_s2cPin(false)) return false;
		denyAllocation = refuseGeneral = failLog = true;
		thread->notifyDead(); thread->notifyDead(); Thread::drain();
		bool retained = native->primaryReleases == 1 && native->references == 0 &&
			thread->_s2cRetired && thread->_s2cPins == 2 && semaphoresDestroyed == 0 &&
			!thread->_s2cPin(false) && !thread->_s2cPin(true);
		for (auto* semaphore : semaphores) retained &= semaphore->alive;
		retained &= semaphores[0]->wakes == 2 && semaphores[1]->wakes == 2 &&
			semaphores[2]->wakes == 2 && semaphores[3]->wakes == 0;
		inKernel = true; semaphoreReleaseLock = &thread->_rwlock;
		thread->_s2cUnpin();
		bool firstCaller = semaphoresDestroyed == 0 && thread->_s2cPins == 1;
		thread->_s2cUnpin();
		bool finalCaller = semaphoresDestroyed == 4 && thread->_s2cPins == 0 && destructionUnlocked &&
			!thread->_s2cPerformSempahore && !thread->_s2cReplySempahore &&
			!thread->_s2cInterruptEnterSemaphore && !thread->_s2cInterruptExitSemaphore;
		semaphoreReleaseLock = nullptr; inKernel = false;
		thread.reset(); process->notifyDead(); Thread::drain(); process.reset();
		denyAllocation = failLog = false;
		return retained && firstCaller && finalCaller && semaphoresDestroyed == 5;
	}, "death wakes retained S2C waiters without allocation, refuses new pins, and destroys the generation outside locks only after its final caller returns");
	for (bool retireDuringCall : {false, true}) {
		check([retireDuringCall] {
			auto process = registerProcess(); auto thread = registerThread(process, 11);
			unsigned calls = 0; bool heldDuringCallback = false;
			Message failedRequest(0, 0), nextRequest(0, 0), response(1, 0);
			response.data()[0] = 73;
			thread->s2cOperation = [&]() -> std::optional<Message> {
				++calls;
				if (retireDuringCall) thread->_s2cRetire();
				heldDuringCallback = thread->_s2cPins == 1 && semaphoresDestroyed == 0;
				throw 42;
			};
			denyAllocation = true; inKernel = true; semaphoreReleaseLock = &thread->_rwlock;
			bool caught = false; int error = 0;
			try { (void)thread->_s2cPerform(std::move(failedRequest), 0, 0, error); }
			catch (int value) { caught = value == 42; }
			bool released = thread->_s2cPins == 0 && semaphoresDestroyed == (retireDuringCall ? 4U : 0U) && destructionUnlocked;
			if (!retireDuringCall) {
				thread->s2cOperation = [&response] { return std::optional<Message>(std::move(response)); };
				auto reply = thread->_s2cPerform(std::move(nextRequest), 0, 0, error);
				released &= reply && reply->data().size() == 1 && reply->data()[0] == 73 && thread->_s2cPins == 0;
			}
			semaphoreReleaseLock = nullptr; inKernel = false;
			process->notifyDead(); Thread::drain(); thread.reset(); process.reset();
			denyAllocation = false;
			return caught && calls == 1 && heldDuringCallback && released && semaphoresDestroyed == 5;
		}, retireDuringCall ? "an actual S2C wrapper exception releases the last retired pin exactly once outside locks and preserves the exception" :
			"an actual S2C wrapper exception releases its live pin without allocation and permits the next caller");
	}
	check([] {
		auto process = registerProcess(); beforeThreadPublication = [process] { process->notifyDead(); };
		bool refused = false; try { registerThread(process, 11); } catch (const std::system_error& error) { refused = error.code().value() == ESRCH; }
		Thread::drain(); bool empty = process->_threads.empty() && threads.size() == 0;
		process.reset(); return refused && empty && nativeTasks[0].references == 0 && nativeThreads[0].references == 0 && destructionUnlocked;
	}, "death during Thread initialization prevents reinsertion into the retired Process map");
	std::printf("ORDINARY_LIFETIME_RESULT checks=%u failures=%u\n", checks, failures);
	return failures ? 1 : 0;
}
