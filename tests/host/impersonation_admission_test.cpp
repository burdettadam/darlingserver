// Complete production admission/scheduler/death and Server scheduling bodies,
// real WorkQueue and native synchronization. Native references, cleanup
// dispatch, StackPool, logs and surrounding Process/Call services are seams.
#ifdef DSERVER_ASAN
#undef DSERVER_ASAN
#endif
#define DSERVER_ASAN 0
#define KERNEL_CLEANUP_CONTROL 1
#define KERNEL_ASYNC_CONTROL 1
#define IMPERSONATION_CONTROL 1
#include "microthread_stubs.hpp"
#include <array>
#include <chrono>
#include <new>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

static std::atomic<bool> denyAllocations{false};
static thread_local unsigned failAllocation = 0;
static thread_local bool inKernel = false;
void* operator new(std::size_t size) {
	if (denyAllocations || (failAllocation && --failAllocation == 0)) throw std::bad_alloc();
	if (void* memory = std::malloc(size ? size : 1)) return memory;
	throw std::bad_alloc();
}
void* operator new[](std::size_t size) { return ::operator new(size); }
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }
void operator delete[](void* memory) noexcept { std::free(memory); }
void operator delete[](void* memory, std::size_t) noexcept { std::free(memory); }

struct NativeRecord {
	DarlingServer::Thread* context = nullptr;
	std::weak_ptr<DarlingServer::Thread> owner;
	std::atomic<unsigned> references{1}, releases{0};
};
static std::array<NativeRecord, 16> records;
static unsigned created = 0;
static NativeRecord& native(void* context) {
	for (unsigned i = 0; i < created; ++i) if (records[i].context == context) return records[i];
	std::abort();
}
static void dtape_thread_release(void* context) {
	auto& record = native(context);
	if (!inKernel || !record.references || record.owner.expired()) std::abort();
	++record.releases;
	if (--record.references == 0) record.context->_dispose(context);
}
static void dtape_thread_dying(void* context) {
	if (!context || !native(context).references) std::abort();
}
struct dtape_semaphore_t {};
static void dtape_semaphore_destroy(void*) { std::abort(); }
static void dtape_semaphore_up(dtape_semaphore_t*) { std::abort(); }
namespace DarlingServer {
struct KernelAsyncRunner { std::unique_ptr<PreparedKernelWork> cleanup; };
struct FixtureRegistry { bool unregisterEntry(const std::shared_ptr<Thread>&) { return false; } };
static FixtureRegistry& threadRegistry() { static FixtureRegistry registry; return registry; }
static std::array<std::unique_ptr<PreparedKernelWork>, 32> cleanup;
static std::mutex cleanupMutex;
std::unique_ptr<PreparedKernelWork> Thread::prepareKernelCleanup(std::function<void()> callback) {
	return std::make_unique<PreparedKernelWork>(std::move(callback));
}
void Thread::postKernelCleanup(std::unique_ptr<PreparedKernelWork> work) noexcept {
	if (!work) return;
	std::lock_guard lock(cleanupMutex);
	for (auto& slot : cleanup) if (!slot) { slot = std::move(work); return; }
	std::terminate();
}
void Thread::kernelAsync(std::function<void()>) { std::abort(); }
void Thread::drainFixture() {
	const bool previous = inKernel; inKernel = true;
	for (;;) {
		std::unique_ptr<PreparedKernelWork> work;
		{
			std::lock_guard lock(cleanupMutex);
			for (auto& slot : cleanup) if (slot) { work = std::move(slot); break; }
		}
		if (!work) break;
		work->_function();
	}
	inKernel = previous;
}
}
#include IMPERSONATION_ADMISSION_INC

using DarlingServer::Thread;
using DarlingServer::Server;
static std::shared_ptr<Thread> makeThread(bool nativeState = true) {
	auto thread = std::make_shared<Thread>(Thread::UninitializedKernelThreadConstructorTag{});
	if (nativeState) {
		auto& record = records.at(created++); record.context = thread.get(); record.owner = thread;
		thread->_dtapeThread = thread.get();
		thread->_selfReference = thread;
		thread->_primaryRelease = Thread::prepareKernelCleanup([weak = std::weak_ptr<Thread>(thread)] {
			auto owner = weak.lock(); if (!owner) std::abort(); owner->_releasePrimaryResources();
		});
		thread->_primaryReleasePrepared = true;
	}
	return thread;
}
// The historical adapter performs the actual old pair, including its failure
// to unwind when the operation throws. It does not implement a substitute
// reservation, terminal check, cancellation or wake algorithm.
static int scoped(const std::shared_ptr<Thread>& self, const std::shared_ptr<Thread>& target,
	const std::function<void()>& operation) {
#if IMPERSONATION_SCOPED
	return self->withImpersonation(target, operation);
#else
	try {
		auto previous = self->impersonatingThread();
		self->impersonate(target);
		operation();
		self->impersonate(previous);
		return 0;
	} catch (const std::bad_alloc&) { return ENOMEM; }
	catch (const std::system_error& exception) { return exception.code().value(); }
	catch (...) { return EIO; }
#endif
}
template<class Predicate> static bool waitFor(Predicate predicate) {
	const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
	while (!predicate()) {
		if (std::chrono::steady_clock::now() >= until) return false;
		std::this_thread::yield();
	}
	return true;
}
static bool waiting(const std::shared_ptr<Thread>& target, size_t count = 1) {
	std::shared_lock lock(target->_rwlock);
#if IMPERSONATION_SCOPED
	return target->_impersonationReservations >= count;
#else
	(void)count;
	return target->_deferralState != Thread::DeferralState::NotDeferred;
#endif
}
static bool retired(std::shared_ptr<Thread>& target) {
	auto* context = target.get();
	if (!target->_dead) target->notifyDead();
	Thread::drainFixture(); target.reset();
	return native(context).references == 0 && native(context).releases == 1 && native(context).owner.expired();
}
static void initialize() { Server::sharedInstance(); DarlingServer::Process::kernelProcess(); }
template<class Operation> static int isolated(Operation operation) {
	std::fflush(nullptr); pid_t child = fork(); if (child < 0) return -1;
	if (!child) {
		alarm(6); std::set_terminate([] { std::_Exit(73); }); bool result = false;
		try { initialize(); result = operation(); }
		catch (...) { denyAllocations = false; failAllocation = 0; }
		std::_Exit(result ? 0 : 1);
	}
	int status = 0; pid_t waited; do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
	return waited == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
static unsigned checks = 0, failures = 0;
template<class Operation> static void report(Operation operation, const char* message) {
	int status = isolated(operation); ++checks; if (status) ++failures;
	std::printf("%s %s (child=%d)\n", status ? "FAIL" : "PASS", message, status); std::fflush(stdout);
}

int main() {
	alarm(90);
#if IMPERSONATION_SCOPED
	report([] {
		auto borrower = makeThread(false), target = makeThread(); currentThreadVar = borrower;
		// A native task mutex resolves current_thread() inside the exec lock.
		auto current = [&] {
			std::unique_lock lock(borrower->_rwlock);
			return borrower->impersonatingThread();
		};
		if (current()) std::_Exit(1);
		bool matched = false;
		int status = scoped(borrower, target, [&] { matched = current() == target; });
		bool restored = !current();
		currentThreadVar.reset();
		return status == 0 && matched && restored && retired(target);
	}, "native current-thread lookup under the thread write lock preserves the admitted context");
#endif
	for (unsigned state = 0; state != 3; ++state) {
		report([state] {
			auto borrower = makeThread(false), target = makeThread(); currentThreadVar = borrower;
			if (state == 1) target->_scheduleRelease(); else target->notifyDead();
			if (state == 2) Thread::drainFixture();
			unsigned calls = 0;
			int status = scoped(borrower, target, [&] { ++calls; });
			if (status != ESRCH || calls || borrower->impersonatingThread() || target->_running) std::_Exit(1);
			if (state == 1) { Thread::drainFixture(); target->_dead = true; }
			currentThreadVar.reset(); return retired(target);
		}, state == 0 ? "death refuses a fresh borrow before primary cleanup executes" :
			state == 1 ? "scheduled release refuses fresh admission even before dead state is published" :
			"final native disposal refuses admission while a C++ observer still exists");
	}
	report([] {
		auto borrower = makeThread(false), target = makeThread(); currentThreadVar = borrower;
		unsigned calls = 0;
		if (scoped(borrower, borrower, [&] { ++calls; }) != EINVAL || calls) std::_Exit(1);
		if (scoped(borrower, nullptr, [&] { ++calls; }) != EINVAL || calls) std::_Exit(1);
		currentThreadVar.reset();
		if (scoped(borrower, target, [&] { ++calls; }) != EINVAL || calls) std::_Exit(1);
		return retired(target);
	}, "self, null and noncurrent callers are refused without changing admitted context");
	report([] {
		auto borrower = makeThread(false), first = makeThread(), second = makeThread(); currentThreadVar = borrower;
		bool valid = true; unsigned calls = 0;
		int result = scoped(borrower, first, [&] {
			valid &= scoped(borrower, first, [&] { ++calls; valid &= borrower->impersonatingThread() == first; }) == 0;
			valid &= scoped(borrower, second, [&] {
				valid &= scoped(borrower, first, [&] { ++calls; valid &= borrower->impersonatingThread() == first; }) == 0;
				valid &= borrower->impersonatingThread() == second;
			}) == 0;
			valid &= borrower->impersonatingThread() == first && first->_running;
		});
		currentThreadVar.reset();
		return result == 0 && valid && calls == 2 && !borrower->impersonatingThread() && retired(first) && retired(second);
	}, "same-target and ancestor reuse preserve the existing reservation and restore each nested context");
	report([] {
		auto borrower = makeThread(false), first = makeThread(), second = makeThread(); currentThreadVar = borrower;
		bool retained = false, restored = false; int inner = -1;
		int result = scoped(borrower, first, [&] {
			inner = scoped(borrower, second, [&] {
				first->notifyDead(); second->notifyDead(); Thread::drainFixture();
				retained = native(first.get()).references == 1 && native(second.get()).references == 1;
			});
			restored = borrower->impersonatingThread() == first && first->_running;
			Thread::drainFixture();
			if (!retained || native(first.get()).references != 1) std::_Exit(1);
		});
		currentThreadVar.reset();
		return result == 0 && inner == 0 && retained && restored && retired(first) && retired(second);
	}, "nested scopes retain the previous native context through death and restore without re-admission");
	for (unsigned exception = 0; exception != 3; ++exception) {
		report([exception] {
			auto borrower = makeThread(false), target = makeThread(); currentThreadVar = borrower;
			int status = scoped(borrower, target, [&] {
				if (exception == 0) throw std::bad_alloc();
				if (exception == 1) throw std::system_error(EBUSY, std::generic_category());
				throw 7;
			});
			const int expected = exception == 0 ? ENOMEM : exception == 1 ? EBUSY : EIO;
			if (status != expected || borrower->impersonatingThread() || target->_running || waiting(target)) std::_Exit(1);
			currentThreadVar.reset(); return retired(target);
		}, exception == 0 ? "allocation exception becomes ENOMEM after releasing only the owned reservation" :
			exception == 1 ? "system exception becomes its errno after restoring the prior context" :
			"other operation exceptions become EIO without escaping async admission");
	}
	report([] {
		auto borrower = makeThread(false), target = makeThread(); currentThreadVar = borrower;
		std::atomic<unsigned> completed{0}; target->setupKernelThread([&] { ++completed; });
		target->defer(false);
		int status = scoped(borrower, target, [&] { target->doWork(); });
		bool preserved = target->_deferralState == Thread::DeferralState::DeferredPending && completed == 0;
		if (!preserved) std::_Exit(1);
		target->undefer(); bool ran = waitFor([&] { return completed == 1; });
		currentThreadVar.reset();
		return status == 0 && ran && waitFor([&] { std::shared_lock lock(target->_rwlock); return !target->_running; }) && retired(target);
	}, "external deferral remains owned by its caller and only external undefer resumes pending work");
	report([] {
		auto borrower = makeThread(false), target = makeThread();
		std::atomic<bool> entered{false}, finish{false}, returned{false}; std::atomic<int> status{-1};
		target->setupKernelThread([&] { entered = true; while (!finish) std::this_thread::yield(); });
		std::thread running([target] { target->doWork(); });
		if (!waitFor([&] { return entered.load(); })) std::_Exit(1);
		std::thread waiter([&] { currentThreadVar = borrower; status = scoped(borrower, target, [] { std::_Exit(1); }); currentThreadVar.reset(); returned = true; });
		if (!waitFor([&] { return waiting(target); })) std::_Exit(1);
		target->notifyDead();
		if (!waitFor([&] { return returned.load(); })) std::_Exit(1);
		bool stillRunning;
		{ std::shared_lock lock(target->_rwlock); stillRunning = target->_running && !target->_releaseScheduled; }
		Thread::drainFixture();
		if (!stillRunning || native(target.get()).references != 1) std::_Exit(1);
		finish = true; running.join(); waiter.join();
		return status == ESRCH && retired(target);
	}, "death cancels a waiting reservation without clearing another host's running use");
	report([] {
		auto first = makeThread(false), second = makeThread(false), target = makeThread();
		std::atomic<bool> nativeEntered{false}, endNative{false}, admitted{false}, endBorrow{false}, canceled{false};
		std::atomic<unsigned> attempts{0}, calls{0}; std::atomic<int> canceledStatus{-1};
		target->setupKernelThread([&] { nativeEntered = true; while (!endNative) std::this_thread::yield(); });
		std::thread running([target] { target->doWork(); });
		if (!waitFor([&] { return nativeEntered.load(); })) std::_Exit(1);
		auto wait = [&](const std::shared_ptr<Thread>& borrower) {
			currentThreadVar = borrower; ++attempts;
			int status = scoped(borrower, target, [&] { if (++calls != 1) std::_Exit(1); admitted = true; while (!endBorrow) std::this_thread::yield(); });
			if (status) { canceledStatus = status; canceled = true; }
			currentThreadVar.reset();
		};
		std::thread a([&] { wait(first); }), b([&] { wait(second); });
		if (!waitFor([&] { return attempts == 2 && waiting(target, 2); })) std::_Exit(1);
		endNative = true; running.join();
		if (!waitFor([&] { return admitted.load(); })) std::_Exit(1);
		target->notifyDead();
		if (!waitFor([&] { return canceled.load(); })) std::_Exit(1);
		{ std::shared_lock lock(target->_rwlock); if (!target->_running || target->_impersonationReservations != 1) std::_Exit(1); }
		Thread::drainFixture(); if (native(target.get()).references != 1) std::_Exit(1);
		endBorrow = true; a.join(); b.join();
		return canceledStatus == ESRCH && calls == 1 && retired(target);
	}, "competing reservations cancel independently and the admitted borrower alone retires running ownership");
	report([] {
		auto borrower = makeThread(false), first = makeThread(), second = makeThread(); currentThreadVar = borrower;
		std::atomic<bool> entered{false}, finish{false}; bool preserved = false; int inner = -1;
		second->setupKernelThread([&] { entered = true; while (!finish) std::this_thread::yield(); });
		std::thread running([second] { second->doWork(); });
		if (!waitFor([&] { return entered.load(); })) std::_Exit(1);
		int status = scoped(borrower, first, [&] {
			inner = scoped(borrower, second, [] { std::_Exit(1); });
			preserved = borrower->impersonatingThread() == first && first->_running;
		});
		finish = true; running.join(); currentThreadVar.reset();
		return status == 0 && inner == EAGAIN && preserved && retired(first) && retired(second);
	}, "nested contention returns EAGAIN while retaining the previous admitted native context");
	report([] {
		auto borrower = makeThread(false), first = makeThread(), target = makeThread(); currentThreadVar = borrower;
		unsigned refused = 0, calls = 0; bool success = false, clean = true;
		int outer = scoped(borrower, first, [&] {
			std::function<void()> operation = [&] { ++calls; };
			for (unsigned failure = 1; failure <= 12; ++failure) {
				failAllocation = failure; int status = scoped(borrower, target, operation); failAllocation = 0;
				clean &= borrower->impersonatingThread() == first && first->_running && !target->_running && !waiting(target);
				if (status == 0) { success = true; break; }
				if (status != ENOMEM || calls) { clean = false; break; }
				++refused;
			}
		});
		currentThreadVar.reset();
		std::printf("scoped pre-reservation allocation refusals: %u\n", refused);
		std::fflush(stdout);
		return outer == 0 && success && clean && calls == 1 && refused == 3 && retired(first) && retired(target);
	}, "each state, prepared-item and control-block allocation fails before reservation and permits retry");
	report([] {
		auto borrower = makeThread(false), target = makeThread(); currentThreadVar = borrower;
		std::atomic<unsigned> completed{0}, permanentRoute{0};
		target->_preparedSchedule = [&] { ++permanentRoute; };
		target->setupKernelThread([&] { ++completed; }); Thread::stackPool.allocate(target->_preparedStartupStack);
		int status = scoped(borrower, target, [&] {
			target->doWork(); denyAllocations = true;
		});
		bool ran = waitFor([&] { return completed == 1; }); denyAllocations = false;
		if (!ran || !waitFor([&] { std::shared_lock lock(target->_rwlock); return !target->_running; })) std::_Exit(1);
		Server::sharedInstance().scheduleThread(target);
		currentThreadVar.reset();
		return status == 0 && permanentRoute == 1 && retired(target);
	}, "reservation unwind posts its real prepared wake without allocation or replacing the permanent route");
	report([] {
		auto borrower = makeThread(false), target = makeThread(); auto* context = target.get();
		std::atomic<bool> entered{false}, finish{false}, returned{false}; std::atomic<int> status{-1};
		target->setupKernelThread([&] { entered = true; while (!finish) std::this_thread::yield(); });
		std::thread running([target] { target->doWork(); });
		if (!waitFor([&] { return entered.load(); })) std::_Exit(1);
		std::thread waiter([&] { currentThreadVar = borrower; status = scoped(borrower, target, [] { std::_Exit(1); }); currentThreadVar.reset(); returned = true; });
		if (!waitFor([&] { return waiting(target); })) std::_Exit(1);
		target->doWork(); // a real scheduler request is parked by the reservation
		denyAllocations = true; target->notifyDead();
		if (!waitFor([&] { return returned.load(); })) std::_Exit(1);
		{
			std::shared_lock lock(target->_rwlock);
			if (!target->_running || !target->_impersonationWorkPending || !target->_impersonationWake || target->_impersonationWakePosted) std::_Exit(1);
		}
		finish = true; running.join(); waiter.join(); Thread::drainFixture(); target.reset();
		bool gone = waitFor([&] { return native(context).owner.expired(); }); denyAllocations = false;
		return status == ESRCH && gone && native(context).references == 0 && native(context).releases == 1;
	}, "canceled reservation retains its pending wake until the running host exits and leaves no owner cycle");
	report([] {
		auto borrower = makeThread(false), target = makeThread(); auto* context = target.get(); currentThreadVar = borrower;
		++native(context).references;
		int status = scoped(borrower, target, [&] { target->notifyDead(); Thread::drainFixture(); });
		Thread::drainFixture();
		if (status || native(context).references != 1 || native(context).releases != 1 || target->_dtapeThread != context) std::_Exit(1);
		unsigned calls = 0; status = scoped(borrower, target, [&] { ++calls; });
		if (status != ESRCH || calls) std::_Exit(1);
		currentThreadVar.reset(); target.reset();
		if (native(context).owner.expired()) std::_Exit(1);
		inKernel = true; dtape_thread_release(context); inKernel = false;
		return native(context).references == 0 && native(context).releases == 2 && native(context).owner.expired();
	}, "extra native retain preserves its C++ owner after primary release and never reopens admission");
	report([] {
		auto borrower = makeThread(false), target = makeThread(); currentThreadVar = borrower;
		std::atomic<bool> observed{false};
		std::thread observer([&] { target->waitUntilRunning(); observed = true; });
		// wait() announces entry while still holding the actual Thread lock.
		// Admission cannot take that lock until native wait has released it.
		if (!waitFor([&] { return target->_runningCondvar.waits == 1; })) std::_Exit(1);
		int status = scoped(borrower, target, [&] { if (!waitFor([&] { return observed.load(); })) std::_Exit(1); });
		observer.join(); currentThreadVar.reset();
		return status == 0 && observed && retired(target);
	}, "new admission notifies an already waiting running-state observer before its operation completes");
	report([] {
		auto borrower = makeThread(false), target = makeThread(); auto* context = target.get();
		std::atomic<bool> entered{false}, finish{false}, queueArrived{false}, runQueue{false}; std::atomic<int> status{-1};
		target->setupKernelThread([&] { entered = true; while (!finish) std::this_thread::yield(); });
		std::thread running([target] { target->doWork(); });
		if (!waitFor([&] { return entered.load(); })) std::_Exit(1);
		target->_runningCondvar.delayReacquire = true;
		std::thread waiter([&] { currentThreadVar = borrower; status = scoped(borrower, target, [] { std::_Exit(1); }); currentThreadVar.reset(); });
		if (!waitFor([&] { return waiting(target); })) std::_Exit(1);
		target->beforeFixtureDispatch = [&] { queueArrived = true; while (!runQueue) std::this_thread::yield(); };
		auto queued = Server::sharedInstance()._workQueue.prepare(target);
		Server::sharedInstance()._workQueue.pushPrepared(queued);
		if (!waitFor([&] { return queueArrived.load(); })) std::_Exit(1);
		target->notifyDead(); finish = true; running.join();
		if (!waitFor([&] { return target->_runningCondvar.delayed.load(); })) std::_Exit(1);
		Thread::drainFixture();
		if (native(context).references != 0 || native(context).releases != 1) std::_Exit(1);
		runQueue = true;
		if (!waitFor([&] { return target->fixtureDispatches == 1; })) std::_Exit(1);
		target->_runningCondvar.delayReacquire = false; waiter.join();
		queued.reset(); target.reset();
		return status == ESRCH && waitFor([&] { return native(context).owner.expired(); });
	}, "a late owned queue item after exact native disposal cannot recreate a pending wake for delayed canceled reservations");
	report([] {
		auto borrower = makeThread(false), target = makeThread(); currentThreadVar = borrower;
		std::atomic<unsigned> completed{0}; target->_activeCall = std::make_shared<DarlingServer::Call>();
		target->setupKernelThread([&] { target->_activeCall.reset(); ++completed; });
		int status = scoped(borrower, target, [&] {
			target->notifyDead();
			if (!waitFor([&] { return target->fixtureDispatches == 1; })) std::_Exit(1);
			if (target->_terminating || target->_releaseScheduled || native(target.get()).references != 1) std::_Exit(1);
		});
		if (!waitFor([&] { return target->fixtureDispatches == 2; })) std::_Exit(1);
		currentThreadVar.reset();
		return status == 0 && completed == 1 && retired(target);
	}, "terminal queue refusal still allows a dead Thread's admitted active call to complete before primary release");
	std::printf("IMPERSONATION_ADMISSION_RESULT checks=%u failures=%u\n", checks, failures);
	return failures ? 1 : 0;
}
