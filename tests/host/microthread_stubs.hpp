// Only the surrounding services are stand-ins. The scheduler, continuation,
// suspend and return functions are compiled verbatim from src/thread.cpp.
#pragma once
#include "../../internal-include/darlingserver/native-context-owners.hpp"
#include <cassert>
#include <array>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <csignal>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <queue>
#include <shared_mutex>
#include <stack>
#include <stdexcept>
#include <thread>
#include <sys/types.h>
#include <ucontext.h>
#include <utility>
#include "../../internal-include/darlingserver/blocking-work.hpp"
#if KERNEL_CLEANUP_CONTROL
#include <atomic>
#include <unordered_map>
#include <system_error>
#include <darlingserver/workers.hpp>
#include <darlingserver/prepared-kernel-work.hpp>
#include <libsimple/lock.h>
constexpr uint64_t DTAPE_KERNEL_THREAD_ID_THRESHOLD = 65536;
inline std::atomic<unsigned> liveFixtureStacks{0};
#endif
// Every scheduler fixture represents the native thread as an opaque pointer,
// including configurations that do not extract the async/disposal methods.
using dtape_thread_t = void;
#if KERNEL_ASYNC_CONTROL
struct dtape_semaphore_t;
// Real Stream flush/destruction is tested by logging_test. This seam injects
// constructor/formatting failures into the actual Thread lifecycle expressions.
inline std::atomic<unsigned> fixtureLogFailure{0}, fixtureLogFailures{0};
#endif

inline void check(bool ok, const char* message) {
	if (!ok) {
		std::fprintf(stderr, "FAIL %s\n", message);
		std::_Exit(1);
	}
}

#if !KERNEL_CLEANUP_CONTROL
struct libsimple_lock_t {
	pthread_t owner{};
	unsigned unlocks = 0;
	std::function<void()> afterUnlock;
	std::mutex mutex;
	std::condition_variable cv;
	bool held = false;
};
#define LIBSIMPLE_LOCK_INITIALIZER {}
// libc declares pthread_self constant, but a suspended microthread may
// resume on another host. Force a fresh call for each lock observation.
inline pthread_t currentLockHost() {
	auto volatile current = &pthread_self;
	return current();
}
inline void libsimple_lock_lock(libsimple_lock_t* lock) {
	std::unique_lock guard(lock->mutex);
	lock->cv.wait(guard, [&] { return !lock->held; });
	lock->held = true;
	lock->owner = currentLockHost();
}
inline void libsimple_lock_unlock(libsimple_lock_t* lock) {
	check(pthread_equal(lock->owner, currentLockHost()), "suspension lock is released by its host");
	++lock->unlocks;
	{
		std::lock_guard guard(lock->mutex);
		lock->held = false;
	}
	lock->cv.notify_one();
	if (lock->afterUnlock)
		lock->afterUnlock();
}
#endif

namespace DarlingServer {
struct ImpersonationWake;
#if IMPERSONATION_CONTROL
// Real condition_variable_any with a test-only native scheduling gate. The
// adapter delays lock reacquisition, not the production predicate, so a waiter
// can remain descheduled after notification while the target's lock is free.
struct FixtureRunningCondition {
	std::condition_variable_any native;
	std::atomic<unsigned> waits{0};
	std::atomic<bool> delayReacquire{false}, delayed{false};
	template<class Lock, class Predicate> void wait(Lock& lock, Predicate predicate) {
		struct Reacquire {
			Lock& lock;
			FixtureRunningCondition& condition;
			void unlock() { lock.unlock(); }
			void lockAgain() {
				if (condition.delayReacquire) {
					condition.delayed = true;
					while (condition.delayReacquire) std::this_thread::yield();
				}
				lock.lock();
			}
		};
		struct NativeLock {
			Reacquire& state;
			void unlock() { state.unlock(); }
			void lock() { state.lockAgain(); }
		};
		Reacquire state{lock, *this}; NativeLock observed{state};
		++waits;
		native.wait(observed, predicate);
	}
	void notify_all() noexcept { native.notify_all(); }
};
#endif
struct Log {
	int endLog = 0;
	void mayFail(unsigned stage) {
#if KERNEL_ASYNC_CONTROL
		if (fixtureLogFailure == stage) {
			++fixtureLogFailures;
			throw std::bad_alloc();
		}
#endif
	}
	Log& debug() { mayFail(1); return *this; }
	Log& warning() { mayFail(1); return *this; }
	Log& error() { mayFail(1); return *this; }
	Log& info() { mayFail(1); return *this; }
	template<class T> Log& operator<<(const T&) { mayFail(2); return *this; }
};
struct StackPool {
	struct Stack {
		char* base = nullptr;
		size_t size = 0;
		bool isValid() const { return base != nullptr; }
	};
#if BLOCKING_OFFLOAD_CONTROL
	std::mutex cacheMutex;
	Stack cached;
	~StackPool() { delete[] cached.base; }
#endif
	void allocate(Stack& stack) {
#if BLOCKING_OFFLOAD_CONTROL
		{
			std::lock_guard lock(cacheMutex);
			if (cached.isValid()) { stack = std::exchange(cached, Stack{}); return; }
		}
#endif
		stack = {new char[65536], 65536};
#if KERNEL_CLEANUP_CONTROL
		++liveFixtureStacks;
#endif
	}
	void free(Stack& stack) {
#if BLOCKING_OFFLOAD_CONTROL
		// Poison and immediately reuse a returned stack, matching the native
		// cache's address reuse without exposing stale frame contents.
		std::memset(stack.base, 0xa5, stack.size);
		{
			std::lock_guard lock(cacheMutex);
			std::swap(cached, stack);
		}
		delete[] stack.base; stack = {};
#else
		delete[] stack.base; stack = {};
#endif
#if KERNEL_CLEANUP_CONTROL
		--liveFixtureStacks;
#endif
	}
};
#if KERNEL_CLEANUP_CONTROL
struct Thread;
struct KernelAsyncRunner;
struct Process {
	pid_t id() const { return 0; }
	void _retireSelectedForkChannels(uint64_t) noexcept {}
	std::shared_mutex _rwlock;
	std::unordered_map<uint64_t, std::weak_ptr<Thread>> _threads;
	void* _dtapeTask = this;
	void notifyDead() { std::abort(); }
	static std::shared_ptr<Process> kernelProcess() { static auto process = std::make_shared<Process>(); return process; }
};
#endif
struct Call {
	enum class Number { Other, InterruptEnter };
	Number kind = Number::Other;
	std::function<void()> body;
	int reply = -1;
	Number number() const { return kind; }
	void processCall() { body(); }
	bool isXNUTrap() const { return true; }
	bool isBSDTrap() const { return false; }
	void sendBSDReply(int, unsigned) { std::abort(); }
	void sendBasicReply(int code) { reply = code; }
	void markArmingRefused() {}
};
// a stand-in process: a thread whose call throws has its process ended, and the host tests have none of their own
#if !KERNEL_CLEANUP_CONTROL
struct Process {
	pid_t id() const { return 0; }
	void _retireSelectedForkChannels(uint64_t) noexcept {}
	static std::shared_ptr<Process> kernelProcess() { static auto kernel = std::make_shared<Process>(); return kernel; }
};
#endif
struct Thread: std::enable_shared_from_this<Thread> {
	NativeContextOwners<dtape_thread_t, Thread> _nativeThreadContexts;
	enum class DeferralState { NotDeferred, DeferredNotPending, DeferredPending };
	struct InterruptContext {
		StackPool::Stack savedStack;
		std::function<void()> savedContinuation;
		std::function<void()> continuation;
		std::deque<int> savedReplies;
		std::shared_ptr<Call> interruptedCall;
		uint64_t interruptedCallSinceNs = 0;
	};
	int _tid = 1, _nstid = 1;
	uint64_t eternalID() const { return static_cast<uint64_t>(_tid); }
	mutable std::shared_mutex _rwlock;
	StackPool::Stack _stack;
	BlockingWorkList _blockingWorks;
	StackPool::Stack _preparedStartupStack;
#if KERNEL_CLEANUP_CONTROL
	std::shared_ptr<Process> _process;
	bool _registeredWithProcess = false;
	std::function<void()> _preparedSchedule;
	std::shared_ptr<KernelAsyncRunner> _kernelAsyncRunner;
	std::unique_ptr<PreparedKernelWork> _primaryRelease;
	std::unique_ptr<PreparedKernelWork> _s2cDeathWake;
	bool _primaryReleasePrepared = false;
	struct UninitializedKernelThreadConstructorTag {};
	Thread(UninitializedKernelThreadConstructorTag);
	~Thread() noexcept(false);
	static void initializeKernelCleanup();
	static std::unique_ptr<PreparedKernelWork> prepareKernelCleanup(std::function<void()>);
	static void postKernelCleanup(std::unique_ptr<PreparedKernelWork>) noexcept;
	void resume();
#if KERNEL_ASYNC_CONTROL
	struct KernelThreadConstructorTag {};
	Thread(KernelThreadConstructorTag);
	std::shared_ptr<Thread> _selfReference;
	uintptr_t _cancelMarkedAddress = 0;
	dtape_semaphore_t* _s2cPerformSempahore = nullptr;
	dtape_semaphore_t* _s2cReplySempahore = nullptr;
	dtape_semaphore_t* _s2cInterruptEnterSemaphore = nullptr;
	dtape_semaphore_t* _s2cInterruptExitSemaphore = nullptr;
	static void kernelAsync(std::function<void()>);
	static void kernelSync(std::function<void()>);
	static void _runKernelAsync(std::shared_ptr<Thread>);
	void startKernelThread(std::function<void()>);
	void terminate();
	void _dispose(void*);
	void _releasePrimaryResources();
	int* _takeSpawnPortsLocked() { return nullptr; }
	static void dtape_spawn_port_actions_destroy(int*) { std::abort(); }
	void dropRpcRingLane() {}
	bool _s2cPin(bool); void _s2cUnpin(); void _s2cRetire(); void _s2cWakeForDeath();
	size_t _s2cPins = 0; bool _s2cRetired = false;
#endif
#endif
	ucontext_t _resumeContext{}, _topContext{}, _syscallReturnHereDuringInterrupt{};
	std::function<void()> _continuationCallback, _currentContinuation;
	std::function<void()> _interruptedContinuation;
	libsimple_lock_t* _unlockMeWhenSuspending = nullptr;
	bool _suspended = false, _running = false, _rerunRequested = false, _terminating = false, _dead = false;
	bool _deathNotificationPending = false, _releaseDeferred = false, _releaseScheduled = false;
	size_t _impersonationReservations = 0;
	Thread* _impersonationBorrower = nullptr;
	bool _impersonationWorkPending = false, _impersonationWakePosted = false;
	std::shared_ptr<ImpersonationWake> _impersonationWake;
	bool _pendingCallOverride = false, _handlingInterruptedCall = false, _runPendingCallAfterOverride = false;
	bool _didSyscallReturnDuringInterrupt = false, _interruptedForSignal = false;
	unsigned _bsdReturnValue = 0;
	std::shared_ptr<Call> _pendingCall, _activeCall;
	uint64_t _activeCallSinceNs = 0;
	std::queue<std::shared_ptr<Call>> _pendingInterrupts;
	std::stack<InterruptContext> _interrupts;
	std::deque<int> _pendingSavedReplies;
#if IMPERSONATION_CONTROL
	FixtureRunningCondition _runningCondvar;
	std::function<void()> beforeFixtureDispatch;
	std::atomic<unsigned> fixtureDispatches{0};
	void waitUntilRunning();
	void waitUntilNotRunning();
#else
	std::condition_variable_any _runningCondvar;
#endif
	DeferralState _deferralState = DeferralState::NotDeferred;
#if KERNEL_CLEANUP_CONTROL
	void* _dtapeThread = nullptr;
#else
	void* _dtapeThread = this;
#endif
	pthread_t host{};
	std::function<void()> onExit;
	static StackPool stackPool;
	static std::shared_ptr<Thread> currentThread();
	static void microthreadWorker();
	static void microthreadContinuation();
	static void syscallReturn(int code);
	static void _handleInterruptEnterForCurrentThread(bool transparent);
	void doWork();
#if ORDINARY_LIFETIME_SCHEDULER_CONTROL || IMPERSONATION_CONTROL
	std::shared_ptr<Thread> _impersonating;
	void impersonate(std::shared_ptr<Thread>);
	int withImpersonation(const std::shared_ptr<Thread>&, const std::function<void()>&) noexcept;
	std::shared_ptr<Thread> impersonatingThread() const;
	void _deferLocked(bool, std::unique_lock<std::shared_mutex>&);
	void _undeferLocked(std::unique_lock<std::shared_mutex>&);
	void defer(bool);
	void undefer();
	static void drainFixture();
#endif
#if IMPERSONATION_CONTROL || (ORDINARY_LIFETIME_SCHEDULER_CONTROL && IMPERSONATION_SCOPED)
	void _dispatchImpersonationWork();
#else
	void _dispatchImpersonationWork() { std::abort(); }
#endif
	void suspend(std::function<void()> continuation = nullptr, libsimple_lock_t* unlock = nullptr);
	void setupKernelThread(std::function<void()> continuation);
	void jumpToResume(void*, size_t);
	std::shared_ptr<Process> process() const { return Process::kernelProcess(); }
	void makePendingCallActive() { _activeCall = std::move(_pendingCall); }
	static BlockingCompletion runBlocking(std::function<void()> fn);
	static BlockingCompletion runBlocking(BlockingWorkOptions options,
		std::function<void(const BlockingCancellation&)> fn);
	static BlockingSubmission submitBlocking(BlockingWorkOptions options,
		std::function<void(const BlockingCancellation&)> fn);
	static BlockingSubmission _runBlocking(std::shared_ptr<BlockingWork> owned);
#if BLOCKING_OFFLOAD_CONTROL
	// Construct only the otherwise unreachable capacity-refusal outcome. Real
	// sealed-domain submission is exercised through the extracted Thread body.
	static BlockingSubmission exhaustedSubmissionForControl(std::shared_ptr<BlockingWorkState> work) {
		return BlockingSubmission(BlockingWorkAdmission::Exhausted, std::move(work));
	}
#endif
	BlockingWorkSnapshot snapshotBlockingWork(const BlockingWorkScope& scope = {}) const;
	BlockingWorkCounts countBlockingWork(const BlockingWorkScope& scope = {}) const;
	uint64_t requestBlockingWorkCancellation(const BlockingWorkScope& scope,
		BlockingCancellationReason reason);
#if !KERNEL_CLEANUP_CONTROL
	void resume();
#endif
#if KERNEL_ASYNC_CONTROL
	void notifyDead();
	void _scheduleRelease();
#elif defined(MICROTHREAD_DEATH)
	// thread_death_test.cpp: notifyDead() and _scheduleRelease() are the ones of src/thread.cpp
	std::shared_ptr<Thread> _selfReference;
	uint64_t _cancelMarkedAddress = 0;
	void notifyDead();
	void _scheduleRelease();
	void _dispose() { _selfReference = nullptr; }
	void _s2cWakeForDeath() {}
	void _s2cRetire() {}
	dtape_spawn_port_actions_t* _takeSpawnPortsLocked() { return nullptr; }
	void dropRpcRingLane();
	struct PreparedKernelWork {};
	struct KernelAsyncRunner { std::unique_ptr<PreparedKernelWork> cleanup; };
	std::shared_ptr<KernelAsyncRunner> _kernelAsyncRunner;
	std::unique_ptr<PreparedKernelWork> _s2cDeathWake, _primaryRelease;
	bool _primaryReleasePrepared = false;
	static void postKernelCleanup(std::unique_ptr<PreparedKernelWork>) { std::abort(); }
	void _releasePrimaryResources();
	static void kernelAsync(std::function<void()> fn);
#else
	void notifyDead() { std::abort(); }
	void _scheduleRelease() { std::abort(); }
#endif
};
struct Server {
#if ORDINARY_LIFETIME_SCHEDULER_CONTROL
	struct PreparedThread { std::shared_ptr<Thread> thread; explicit PreparedThread(std::shared_ptr<Thread> value): thread(std::move(value)) {} };
	static Server& sharedInstance() { static Server server; return server; }
	void scheduleThread(std::shared_ptr<Thread>);
	std::shared_ptr<PreparedThread> prepareThreadWake(std::shared_ptr<Thread>);
	void postThreadWake(const std::shared_ptr<PreparedThread>&) noexcept;
#elif KERNEL_CLEANUP_CONTROL
	using PreparedThread = WorkQueue<std::shared_ptr<Thread>>::PreparedItem;
	WorkQueue<std::shared_ptr<Thread>> _workQueue{[](std::shared_ptr<Thread> thread) {
#if IMPERSONATION_CONTROL
		if (thread->beforeFixtureDispatch) thread->beforeFixtureDispatch();
#endif
		thread->doWork();
#if IMPERSONATION_CONTROL
		++thread->fixtureDispatches;
#endif
	}};
	static Server& sharedInstance() { static Server* server = new Server; return *server; }
	void scheduleThread(std::shared_ptr<Thread>);
	std::shared_ptr<PreparedThread> prepareThread(std::shared_ptr<Thread>);
	std::shared_ptr<PreparedThread> prepareThreadWake(std::shared_ptr<Thread>);
	void postThreadWake(const std::shared_ptr<PreparedThread>&) noexcept;
#elif BLOCKING_OFFLOAD_CONTROL
	using PreparedThread = WorkQueue<std::shared_ptr<Thread>>::PreparedItem;
	std::shared_ptr<PreparedThread> prepareThreadWake(std::shared_ptr<Thread>);
	void postThreadWake(const std::shared_ptr<PreparedThread>&) noexcept;
#endif
#if !ORDINARY_LIFETIME_SCHEDULER_CONTROL && !KERNEL_CLEANUP_CONTROL
	std::function<void(std::shared_ptr<Thread>)> scheduler;
	static Server& sharedInstance() { static Server server; return server; }
	void scheduleThread(std::shared_ptr<Thread> thread) {
		check(!!scheduler, "a thread is scheduled only where the test expects it");
		scheduler(std::move(thread));
	}
#endif
};
}

inline void dtape_thread_entering(void* context) {
	static_cast<DarlingServer::Thread*>(context)->host = pthread_self();
}
inline void dtape_thread_exiting(void* context) {
	auto* thread = static_cast<DarlingServer::Thread*>(context);
	check(pthread_equal(thread->host, pthread_self()),
		"doWork returns to the host that entered it");
	if (thread->onExit)
		thread->onExit();
}
inline void dtape_thread_sigexc_enter(void*, bool) {}
inline void dtape_thread_sigexc_enter2(void*) {}
inline DarlingServer::StackPool DarlingServer::Thread::stackPool;
inline DarlingServer::Log threadLog, microthreadLog;
