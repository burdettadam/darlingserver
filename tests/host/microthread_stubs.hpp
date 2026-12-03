// Only the surrounding services are stand-ins. The scheduler, continuation,
// suspend and return functions are compiled verbatim from src/thread.cpp.
#pragma once
#include <cassert>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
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
#include <ucontext.h>
#include <utility>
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
#if KERNEL_ASYNC_CONTROL
using dtape_thread_t = void;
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
};
inline void libsimple_lock_unlock(libsimple_lock_t* lock) {
	check(pthread_equal(lock->owner, pthread_self()), "suspension lock is released by its host");
	++lock->unlocks;
	if (lock->afterUnlock)
		lock->afterUnlock();
}
#endif

namespace DarlingServer {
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
	void allocate(Stack& stack) {
		stack = {new char[65536], 65536};
#if KERNEL_CLEANUP_CONTROL
		++liveFixtureStacks;
#endif
	}
	void free(Stack& stack) {
		delete[] stack.base; stack = {};
#if KERNEL_CLEANUP_CONTROL
		--liveFixtureStacks;
#endif
	}
};
#if KERNEL_CLEANUP_CONTROL
struct Thread;
struct KernelAsyncRunner;
struct Process {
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
struct Thread: std::enable_shared_from_this<Thread> {
	enum class DeferralState { NotDeferred, DeferredNotPending, DeferredPending };
	struct InterruptContext {
		StackPool::Stack savedStack;
		std::function<void()> savedContinuation;
		std::function<void()> continuation;
		std::deque<int> savedReplies;
		std::shared_ptr<Call> interruptedCall;
	};
	int _tid = 1, _nstid = 1;
	std::shared_mutex _rwlock;
	StackPool::Stack _stack;
	StackPool::Stack _preparedStartupStack;
#if KERNEL_CLEANUP_CONTROL
	std::shared_ptr<Process> _process;
	bool _registeredWithProcess = false;
	std::function<void()> _preparedSchedule;
	std::shared_ptr<KernelAsyncRunner> _kernelAsyncRunner;
	std::unique_ptr<PreparedKernelWork> _primaryRelease;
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
#endif
#endif
	ucontext_t _resumeContext{}, _topContext{}, _syscallReturnHereDuringInterrupt{};
	std::function<void()> _continuationCallback, _currentContinuation;
	std::function<void()> _interruptedContinuation;
	libsimple_lock_t* _unlockMeWhenSuspending = nullptr;
	bool _suspended = false, _running = false, _terminating = false, _dead = false;
	bool _deathNotificationPending = false, _releaseDeferred = false, _releaseScheduled = false;
	bool _pendingCallOverride = false, _handlingInterruptedCall = false;
	bool _didSyscallReturnDuringInterrupt = false, _interruptedForSignal = false;
	unsigned _bsdReturnValue = 0;
	std::shared_ptr<Call> _pendingCall, _activeCall;
	std::queue<std::shared_ptr<Call>> _pendingInterrupts;
	std::stack<InterruptContext> _interrupts;
	std::deque<int> _pendingSavedReplies;
	std::condition_variable_any _runningCondvar;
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
#if ORDINARY_LIFETIME_SCHEDULER_CONTROL
	std::shared_ptr<Thread> _impersonating;
	void impersonate(std::shared_ptr<Thread>);
	void _deferLocked(bool, std::unique_lock<std::shared_mutex>&);
	void _undeferLocked(std::unique_lock<std::shared_mutex>&);
	static void drainFixture();
#endif
	void suspend(std::function<void()> continuation = nullptr, libsimple_lock_t* unlock = nullptr);
	void setupKernelThread(std::function<void()> continuation);
	void jumpToResume(void*, size_t);
	void makePendingCallActive() { _activeCall = std::move(_pendingCall); }
#if KERNEL_ASYNC_CONTROL
	void notifyDead();
	void _scheduleRelease();
#else
	void notifyDead() { std::abort(); }
	void _scheduleRelease() { std::abort(); }
#endif
};
struct Server {
#if ORDINARY_LIFETIME_SCHEDULER_CONTROL
	static Server& sharedInstance() { static Server server; return server; }
	void scheduleThread(std::shared_ptr<Thread>);
#elif KERNEL_CLEANUP_CONTROL
	using PreparedThread = WorkQueue<std::shared_ptr<Thread>>::PreparedItem;
	WorkQueue<std::shared_ptr<Thread>> _workQueue{[](std::shared_ptr<Thread> thread) { thread->doWork(); }};
	static Server& sharedInstance() { static Server* server = new Server; return *server; }
	void scheduleThread(std::shared_ptr<Thread>);
	std::shared_ptr<PreparedThread> prepareThread(std::shared_ptr<Thread>);
#else
	static Server& sharedInstance() { static Server server; return server; }
	void scheduleThread(std::shared_ptr<Thread>) { std::abort(); }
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
