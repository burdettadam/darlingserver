// A call that has to do blocking host work (reading big procfs files, for instance) hands that work to
// Thread::runBlocking(). The microthread of the call is suspended until the work is done, so the server's call
// loop goes on with the calls of other threads meanwhile instead of waiting for it.
//
// Thread::runBlocking(), the scheduler, suspension and resumption are compiled verbatim from src/thread.cpp
// (tests/host/microthread-inc.sh plus tests/host/extract-static.sh), and the work queue is the real
// internal-include/darlingserver/workers.hpp. The calls and the server are stand-ins: the server's main loop is
// modelled by one thread that runs each call inline when the queue is idle, as Server::start() does.
//
// Without an argument, checks that fast calls that arrive while a slow call does 400 ms of blocking work are not
// held up by it, that results and exceptions come back to the caller, and that a signal (an interrupt_enter)
// handled while the work runs leaves the call to finish afterwards. With `bench [seconds [calls]]`, it also
// measures the latency of fast calls arriving every millisecond during a slow call of that many seconds
// (default 5), once with the work done right in the call (the old behaviour) and once through runBlocking().
#define DSERVER_ASAN 0
#define BLOCKING_OFFLOAD_CONTROL 1
#include <darlingserver/workers.hpp>
#include "microthread_stubs.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <string>
#include <system_error>
#include <vector>
#include <new>

// Observe admission failures and the actual delete of the Work allocation.
// No fixture ownership is added to Work or to its discardable stack.
static thread_local long allocationFailureAfter = -1;
static thread_local bool discoverAllocationSize = false, watchWorkAllocation = false;
static thread_local size_t discoveredAllocationSize = 0;
static size_t workAllocationSize = 0;
static std::atomic<bool> denyAllocations{false};
static std::atomic<unsigned> failedAllocations{0}, watchedWorkDeletes{0};
static std::atomic<void*> watchedWorkAllocation{nullptr};

void* operator new(size_t size) {
	if (denyAllocations || allocationFailureAfter == 0) {
		allocationFailureAfter = -1;
		++failedAllocations;
		throw std::bad_alloc();
	}
	if (allocationFailureAfter > 0) --allocationFailureAfter;
	void* value = std::malloc(size ? size : 1);
	if (!value) throw std::bad_alloc();
	if (discoverAllocationSize) discoveredAllocationSize = size;
	if (watchWorkAllocation && size == workAllocationSize) {
		watchedWorkAllocation = value;
		watchWorkAllocation = false;
	}
	return value;
}
void operator delete(void* value) noexcept {
	if (value && value == watchedWorkAllocation.load()) {
		watchedWorkAllocation = nullptr;
		++watchedWorkDeletes;
	}
	std::free(value);
}
void* operator new[](size_t size) { return ::operator new(size); }
void operator delete[](void* value) noexcept { ::operator delete(value); }
void operator delete(void* value, size_t) noexcept { ::operator delete(value); }
void operator delete[](void* value, size_t) noexcept { ::operator delete(value); }
#include MICROTHREAD_INC

using DarlingServer::Call;
using DarlingServer::Thread;
using Clock = std::chrono::steady_clock;

static DarlingServer::WorkQueue<std::shared_ptr<Thread>>& callQueue() {
	static DarlingServer::WorkQueue<std::shared_ptr<Thread>> queue([](std::shared_ptr<Thread> thread) {
		thread->doWork();
	});
	return queue;
}

std::shared_ptr<DarlingServer::Server::PreparedThread> DarlingServer::Server::prepareThreadWake(std::shared_ptr<Thread> thread) {
	return callQueue().prepare(std::move(thread));
}
void DarlingServer::Server::postThreadWake(const std::shared_ptr<PreparedThread>& prepared) noexcept {
	callQueue().pushPrepared(prepared);
}

// what the main loop does with a call it has just received
static void dispatch(std::shared_ptr<Thread> thread) {
	if (!callQueue().tryRunInline(thread))
		callQueue().push(std::move(thread));
}

static std::shared_ptr<Thread> threadWithCall(std::function<void()> body) {
	auto thread = std::make_shared<Thread>();
	thread->_pendingCall = std::make_shared<Call>();
	thread->_pendingCall->body = std::move(body);
	return thread;
}

static bool waitFor(const std::function<bool()>& condition, std::chrono::milliseconds limit) {
	auto deadline = Clock::now() + limit;
	while (!condition()) {
		if (Clock::now() > deadline)
			return false;
		std::this_thread::sleep_for(std::chrono::microseconds(200));
	}
	return true;
}

struct Latencies {
	std::vector<double> ms;
	double percentile(double p) const {
		std::vector<double> sorted = ms;
		std::sort(sorted.begin(), sorted.end());
		return sorted[std::min(sorted.size() - 1, static_cast<size_t>(p / 100.0 * sorted.size()))];
	}
};

// one slow call doing `slow` of blocking work, then `count` fast calls arriving `spacing` apart, all through the
// main loop stand-in; returns how long each fast call took from its arrival to its completion
static Latencies runLoad(bool offload, std::chrono::milliseconds slow, size_t count, std::chrono::microseconds spacing) {
	std::atomic<bool> slowDone = false;
	auto work = [slow] { std::this_thread::sleep_for(slow); };
	auto slowThread = threadWithCall([&] {
		if (offload)
			Thread::runBlocking(work);
		else
			work();
		slowDone = true;
	});

	std::vector<std::atomic<int64_t>> finished(count);
	std::vector<Clock::time_point> arrival(count);
	std::vector<std::shared_ptr<Thread>> fast;
	for (size_t i = 0; i < count; ++i) {
		finished[i] = -1;
		fast.push_back(threadWithCall([&finished, i] {
			finished[i] = Clock::now().time_since_epoch().count();
		}));
	}

	auto start = Clock::now();
	dispatch(slowThread);
	for (size_t i = 0; i < count; ++i) {
		arrival[i] = start + spacing * (i + 1);
		std::this_thread::sleep_until(arrival[i]);
		dispatch(fast[i]);
	}

	check(waitFor([&] { return slowDone.load(); }, slow + std::chrono::seconds(10)), "the slow call completes");
	check(waitFor([&] {
		return std::all_of(finished.begin(), finished.end(), [](const auto& t) { return t.load() >= 0; });
	}, std::chrono::seconds(10)), "every fast call completes");

	Latencies result;
	for (size_t i = 0; i < count; ++i) {
		auto done = Clock::time_point(Clock::duration(finished[i].load()));
		result.ms.push_back(std::chrono::duration<double, std::milli>(done - arrival[i]).count());
	}
	return result;
}

static void report(const char* label, const Latencies& latencies) {
	std::printf("%-28s calls %zu  p50 %8.3f ms  p90 %8.3f ms  p99 %8.3f ms  max %8.3f ms\n", label, latencies.ms.size(),
		latencies.percentile(50), latencies.percentile(90), latencies.percentile(99), latencies.percentile(100));
}

static void checkFastCallsGoOn() {
	auto latencies = runLoad(true, std::chrono::milliseconds(400), 100, std::chrono::microseconds(2000));
	report("runBlocking, 400 ms slow", latencies);
	// arrivals span 200 ms, all inside the slow call; a scheduler that waits for the slow call makes the
	// first of them wait about 400 ms
	check(latencies.percentile(100) < 100, "fast calls are not held up by the blocking work");
	std::puts("PASS fast calls go on while blocking work runs");
}

static void checkResults() {
	std::atomic<bool> done = false;
	int value = 0;
	bool caught = false;
	bool sameThread = false;
	auto thread = threadWithCall([&] {
		auto self = Thread::currentThread();
		Thread::runBlocking([&] { value = 42; });
		try {
			Thread::runBlocking([] { throw std::system_error(EFAULT, std::generic_category()); });
		} catch (const std::system_error& e) {
			caught = e.code().value() == EFAULT;
		}
		sameThread = Thread::currentThread() == self;
		done = true;
	});
	dispatch(thread);
	check(waitFor([&] { return done.load(); }, std::chrono::seconds(5)), "a call with blocking work completes");
	check(value == 42, "the work's result is there when runBlocking() returns");
	check(caught, "an exception of the work is rethrown in the call");
	check(sameThread, "the call is still its own microthread afterwards");

	// outside a microthread (e.g. on the main loop before any call runs), the work just runs
	bool ran = false;
	Thread::runBlocking([&] { ran = true; });
	check(ran, "runBlocking() outside a microthread runs the work in place");
	std::puts("PASS results and exceptions come back");
}

// A signal arrives while the call waits for its blocking work: interrupt_enter runs on the thread, resumes the
// interrupted call (which goes back to waiting), and both finish once the work is done.
static void checkInterruptWhileBlocked() {
	std::mutex mutex;
	std::condition_variable cv;
	bool workEntered = false, releaseWork = false;
	std::atomic<bool> callDone = false, interruptDone = false;

	auto thread = threadWithCall([&] {
		Thread::runBlocking([&] {
			std::unique_lock lock(mutex);
			workEntered = true;
			cv.notify_all();
			cv.wait(lock, [&] { return releaseWork; });
		});
		callDone = true;
		Thread::syscallReturn(7);
	});
	auto call = thread->_pendingCall;
	dispatch(thread);

	{
		std::unique_lock lock(mutex);
		check(cv.wait_for(lock, std::chrono::seconds(5), [&] { return workEntered; }), "the blocking work starts");
	}
	check(waitFor([&] {
		std::shared_lock lock(thread->_rwlock);
		return thread->_suspended && !thread->_running;
	}, std::chrono::seconds(5)), "the call is suspended while its work runs");

	auto interrupt = std::make_shared<Call>();
	interrupt->kind = Call::Number::InterruptEnter;
	interrupt->body = [&] {
		Thread::_handleInterruptEnterForCurrentThread(false);
		interruptDone = true;
	};
	{
		std::unique_lock lock(thread->_rwlock);
		thread->_pendingCall = interrupt;
	}
	dispatch(thread);
	check(waitFor([&] {
		std::shared_lock lock(thread->_rwlock);
		return thread->_handlingInterruptedCall && thread->_suspended && !thread->_running;
	}, std::chrono::seconds(5)), "the interrupted call goes back to waiting for its work");
	check(!callDone && !interruptDone, "neither finishes before the work does");

	{
		std::lock_guard lock(mutex);
		releaseWork = true;
	}
	cv.notify_all();
	check(waitFor([&] { return callDone && interruptDone; }, std::chrono::seconds(5)),
		"the call and then the interrupt finish once the work is done");
	check(call->reply == 7, "the interrupted call sends its reply");
	std::puts("PASS a signal while blocked leaves the call to finish");
}

// A new call can replace a call that is suspended in runBlocking() (the suspended call can never resume then): the
// scheduler discards the old call's stack. The work, still running, must not touch that stack when it finishes.
static void checkDiscardedStack() {
	std::mutex mutex;
	std::condition_variable cv;
	bool workEntered = false, releaseWork = false;
	std::atomic<bool> workFinished = false, newCallEntered = false, newCallDone = false, oldCallResumed = false;
	std::atomic<unsigned> resultDestroyed{0};
	struct Result {
		Thread* thread;
		std::atomic<unsigned>* destroyed;
		~Result() {
			std::unique_lock lock(thread->_rwlock);
			++*destroyed;
		}
	};
	std::weak_ptr<Result> captured;
	unsigned previousDeletes = watchedWorkDeletes;

	auto thread = threadWithCall([&] {
		auto owner = std::make_shared<Result>();
		owner->thread = Thread::currentThread().get();
		owner->destroyed = &resultDestroyed;
		captured = owner;
		watchWorkAllocation = true;
		try {
			auto completion = Thread::runBlocking([&, owner = std::move(owner)] {
				std::unique_lock lock(mutex);
				workEntered = true;
				cv.notify_all();
				cv.wait(lock, [&] { return releaseWork; });
				workFinished = true;
				throw owner;
			});
		} catch (...) {}
		oldCallResumed = true;
	});
	dispatch(thread);
	{
		std::unique_lock lock(mutex);
		check(cv.wait_for(lock, std::chrono::seconds(5), [&] { return workEntered; }), "the blocking work starts");
	}
	check(waitFor([&] {
		std::shared_lock lock(thread->_rwlock);
		return thread->_suspended && !thread->_running;
	}, std::chrono::seconds(5)), "the call is suspended while its work runs");

	auto newCall = std::make_shared<Call>();
	newCall->body = [&] {
		newCallEntered = true;
		Thread::currentThread()->suspend();
		newCallDone = true;
	};
	{
		std::unique_lock lock(thread->_rwlock);
		thread->_pendingCall = newCall;
	}
	dispatch(thread);
	check(waitFor([&] {
		std::shared_lock lock(thread->_rwlock);
		return newCallEntered && thread->_suspended && !thread->_running;
	}, std::chrono::seconds(5)), "the unrelated replacement call is suspended");
	const auto retired = thread->countBlockingWork();
	check(retired.running == 1 && retired.detached == 1 && retired.completed == 0 &&
		retired.cancellationRequested == 1,
		"discarding a stack retains its running accepted callback and requests retirement");

	{
		std::lock_guard lock(mutex);
		releaseWork = true;
	}
	cv.notify_all();
	check(waitFor([&] { return workFinished.load(); }, std::chrono::seconds(5)), "the work finishes");

	// the blocking worker is not stuck on the discarded stack: later work still gets done
	std::atomic<bool> laterDone = false;
	dispatch(threadWithCall([&] {
		Thread::runBlocking([] {});
		laterDone = true;
	}));
	check(waitFor([&] { return laterDone.load(); }, std::chrono::seconds(5)), "blocking work after a discarded stack completes");
	check(!oldCallResumed, "the replaced call never resumes");
	check(!newCallDone, "a stale completion does not wake an unrelated replacement suspension");
	check(waitFor([&] { return watchedWorkDeletes == previousDeletes + 1; }, std::chrono::seconds(5)),
		"the entire Work allocation is freed although its call's stack was discarded");
	check(captured.expired() && resultDestroyed == 1, "discarded captures and retained exception owners are released once");
	const auto completed = thread->snapshotBlockingWork();
	check(completed.entries.empty() && completed.totalAccepted == 1 && completed.totalCompleted == 1,
		"only actual callback return removes the retired accepted operation");
	thread->resume();
	check(waitFor([&] { return newCallDone.load(); }, std::chrono::seconds(5)), "the replacement resumes only on its own wake");
	std::puts("PASS discarded Work, result and exception retire without a stale wake");
}

static void checkReusedStackCompletion() {
	std::atomic<bool> oldEntered{false}, releaseOld{false}, releaseNew{false};
	std::atomic<bool> newEntered{false}, newDone{false}, oldResumed{false};
	unsigned beforeDeletes = watchedWorkDeletes;
	auto thread = threadWithCall([&] {
		watchWorkAllocation = true;
		Thread::runBlocking([&] {
			oldEntered = true;
			while (!releaseOld) std::this_thread::yield();
		});
		oldResumed = true;
	});
	dispatch(thread);
	check(waitFor([&] {
		std::shared_lock lock(thread->_rwlock);
		return oldEntered && thread->_suspended && !thread->_running;
	}, std::chrono::seconds(5)), "the original wait parks on its stack");
	void* originalStack = thread->_stack.base;
	auto replacement = std::make_shared<Call>();
	replacement->body = [&] {
		newEntered = true;
		Thread::runBlocking([&] { while (!releaseNew) std::this_thread::yield(); });
		newDone = true;
	};
	{
		std::unique_lock lock(thread->_rwlock);
		thread->_pendingCall = replacement;
	}
	dispatch(thread);
	check(waitFor([&] {
		std::shared_lock lock(thread->_rwlock);
		return newEntered && thread->_suspended && !thread->_running;
	}, std::chrono::seconds(5)), "the replacement has its own accepted blocking wait");
	check(thread->_stack.base == originalStack, "the fixture forces native stack-address reuse");
	releaseOld = true;
	check(waitFor([&] { return watchedWorkDeletes == beforeDeletes + 1; }, std::chrono::seconds(5)),
		"the stale original completion retires its exact owner");
	check(!newDone && !oldResumed, "the replacement stays blocked on its own operation");
	releaseNew = true;
	check(waitFor([&] { return newDone.load(); }, std::chrono::seconds(5)),
		"the replacement attachment survives completion of the old same-address work");
	std::puts("PASS reused stack completion preserves the replacement wait");
}

static void checkPreparationFailures() {
	unsigned failures = 0;
	bool reachedSuccess = false;
	for (long offset = 0; offset < 32; ++offset) {
		std::atomic<bool> done{false}, ran{false};
		bool caught = false;
		unsigned before = failedAllocations;
		auto thread = threadWithCall([&] {
			allocationFailureAfter = offset;
			try { Thread::runBlocking([&] { ran = true; }); }
			catch (const std::bad_alloc&) { caught = true; }
			allocationFailureAfter = -1;
			done = true;
		});
		thread->onExit = [] { allocationFailureAfter = -1; };
		dispatch(thread);
		check(waitFor([&] { return done.load(); }, std::chrono::seconds(5)), "allocation-controlled admission finishes");
		if (!caught) {
			check(ran, "the first fully prepared operation runs");
			reachedSuccess = true;
			break;
		}
		check(failedAllocations == before + 1 && !ran, "a preparation allocation fails before accepting work");
		++failures;
	}
	check(reachedSuccess && failures >= 4, "the sweep covers Work, wake, callback and queue-slot preparation");
	std::printf("PASS %u preparation allocations fail before acceptance\n", failures);
}

static void checkPreparedCompletion() {
	std::atomic<bool> entered{false}, release{false}, done{false};
	unsigned before = failedAllocations;
	int copied = 0;
	auto thread = threadWithCall([&] {
		auto resultOwner = std::make_shared<int>(0);
		auto* result = resultOwner.get();
		auto completed = Thread::runBlocking([&, owner = std::move(resultOwner)] {
			entered = true;
			while (!release) std::this_thread::yield();
			*owner = 73;
		});
		copied = *result;
		denyAllocations = false;
		done = true;
	});
	dispatch(thread);
	check(waitFor([&] {
		std::shared_lock lock(thread->_rwlock);
		return entered && thread->_suspended && !thread->_running;
	}, std::chrono::seconds(5)), "the operation is parked before allocation denial");
	denyAllocations = true;
	release = true;
	check(waitFor([&] { return done.load(); }, std::chrono::seconds(5)), "completion and wake succeed while allocations are denied");
	denyAllocations = false;
	check(copied == 73 && failedAllocations == before, "prepared completion allocates nothing and retains the result for copying");
	std::puts("PASS accepted completion and wake allocate nothing");
}

// with interrupts disabled, a microthread can't suspend: the work runs in place
static void checkInterruptsDisabled() {
	std::atomic<bool> done = false;
	bool inPlace = false;
	dispatch(threadWithCall([&] {
		auto host = std::this_thread::get_id();
		++interruptDisableCount;
		Thread::runBlocking([&] { inPlace = std::this_thread::get_id() == host; });
		--interruptDisableCount;
		done = true;
	}));
	check(waitFor([&] { return done.load(); }, std::chrono::seconds(5)), "the call completes");
	check(inPlace, "with interrupts disabled, the work runs on the call's host");
	std::puts("PASS runBlocking() with interrupts disabled runs in place");
}

static void checkOriginProvenance() {
	using namespace DarlingServer;
	std::atomic<unsigned> invoked{0};
	std::atomic<bool> done{false};
	auto thread = threadWithCall([&] {
		auto* origin = Thread::currentThread().get();
		check(origin != nullptr, "provenance admission runs on an actual scheduled microthread");
		const auto before = origin->snapshotBlockingWork();
		BlockingWorkOptions wrong;
		wrong.provenance.threadIdentity = origin->eternalID() == 1 ? 2 : 1;
		bool refused = false;
		try {
			auto completion = Thread::runBlocking(std::move(wrong),
				[&](const BlockingCancellation&) { ++invoked; });
		} catch (const std::logic_error&) { refused = true; }
		const auto rejected = origin->snapshotBlockingWork();
		check(refused && invoked == 0 && rejected.entries.empty() &&
			rejected.totalAccepted == before.totalAccepted && rejected.totalCompleted == before.totalCompleted,
			"a different nonzero originating identity is refused before invocation or accepted-work accounting");
		BlockingWorkOptions matching;
		matching.provenance.threadIdentity = origin->eternalID();
		auto completion = Thread::runBlocking(std::move(matching),
			[&](const BlockingCancellation&) { ++invoked; });
		const auto completed = origin->snapshotBlockingWork();
		check(invoked == 1 && completion.provenance().threadIdentity == origin->eternalID() &&
			completed.entries.empty() && completed.totalAccepted == before.totalAccepted + 1 &&
			completed.totalCompleted == before.totalCompleted + 1,
			"matching origin still invokes and completes exactly once after the refused admission");
		done = true;
	});
	dispatch(thread);
	check(waitFor([&] { return done.load(); }, std::chrono::seconds(5)), "the originating-identity control completes");
	std::puts("PASS mismatched originating identity refuses before acceptance and matching origin still completes");
}

static void checkScopedCancellation() {
	using namespace DarlingServer;
	auto domain = std::make_shared<BlockingCancellationDomain>();
	std::atomic<bool> entered{false}, explicitObserved{false}, retirementObserved{false};
	std::atomic<bool> release{false}, done{false};
	BlockingWorkProvenance returned;
	auto thread = threadWithCall([&] {
		BlockingWorkOptions options;
		options.provenance.processIdentity = 93;
		options.provenance.imageSequence = 4;
		options.provenance.execSequence = 5;
		options.provenance.attempt = 6;
		options.provenance.phase = BlockingWorkPhase::ReplacementCapture;
		options.provenance.kind = BlockingWorkKind::CaptureMemory;
		options.cancellationDomain = domain;
		auto completion = Thread::runBlocking(std::move(options), [&](const BlockingCancellation& cancellation) {
			entered = true;
			while (!cancellation.cancellationRequested()) std::this_thread::yield();
			check(!cancellation.retirementRequested(), "an explicit request does not retire live guest work");
			explicitObserved = true;
			while (!cancellation.retirementRequested()) std::this_thread::yield();
			retirementObserved = true;
			while (!release) std::this_thread::yield();
		});
		returned = completion.provenance();
		check(completion.cancellationRequested(), "completed ownership retains the observed cancellation");
		done = true;
	});
	dispatch(thread);
	check(waitFor([&] { return entered.load(); }, std::chrono::seconds(5)), "typed native work enters");
	BlockingWorkScope selected;
	selected.processIdentity = 93; selected.threadIdentity = thread->eternalID();
	selected.imageSequence = 4; selected.execSequence = 5; selected.attempt = 6;
	selected.phase = BlockingWorkPhase::ReplacementCapture; selected.kind = BlockingWorkKind::CaptureMemory;
	auto wrong = selected; wrong.imageSequence = 5;
	check(thread->requestBlockingWorkCancellation(wrong, BlockingCancellationReason::ExplicitRequest) == 0,
		"an unrelated image cannot select this accepted callback");
	check(thread->requestBlockingWorkCancellation(selected, BlockingCancellationReason::ExplicitRequest) == 1,
		"exact provenance selects the one accepted callback");
	check(waitFor([&] { return explicitObserved.load(); }, std::chrono::seconds(5)), "the callback observes the explicit request");
	domain->requestCancellation(BlockingCancellationReason::ImageRetired);
	check(waitFor([&] { return retirementObserved.load(); }, std::chrono::seconds(5)), "the retained domain propagates image retirement");
	const auto running = thread->countBlockingWork(selected);
	check(running.running == 1 && running.completed == 0 && running.detached == 0 && running.cancellationRequested == 1 &&
		running.cancellationObserved == 1 && !done,
		"observed cancellation does not complete or detach a native callback still running");
	release = true;
	check(waitFor([&] { return done.load(); }, std::chrono::seconds(5)), "the typed call resumes after actual callback return");
	check(selected.matches(returned), "completion retains exact provenance for the accepted operation");
	const auto finished = thread->snapshotBlockingWork(selected);
	check(finished.entries.empty() && finished.totalAccepted == 1 && finished.totalCompleted == 1,
		"the completed callback leaves the accepted set exactly once");

	std::atomic<unsigned> invoked{0};
	std::atomic<bool> lateDone{false};
	auto phaseDomain = std::make_shared<BlockingCancellationDomain>(domain);
	auto late = threadWithCall([&] {
		BlockingWorkOptions options; options.cancellationDomain = phaseDomain;
		auto completion = Thread::runBlocking(std::move(options), [&](const BlockingCancellation& cancellation) {
			check(cancellation.retirementRequested(), "late admission inherits its retired parent domain");
			++invoked;
		});
		lateDone = true;
	});
	dispatch(late);
	check(waitFor([&] { return lateDone.load(); }, std::chrono::seconds(5)) && invoked == 1,
		"preexisting cancellation preserves one callback invocation and its own refusal decision");
	std::puts("PASS exact accepted-work scope, cooperative retirement and late admission");
}

int main(int argc, char** argv) {
	discoverAllocationSize = true;
	auto sizeProbe = std::make_shared<DarlingServer::BlockingWork>();
	discoverAllocationSize = false;
	workAllocationSize = discoveredAllocationSize;
	sizeProbe.reset();
	DarlingServer::Server::sharedInstance().scheduler = [](std::shared_ptr<Thread> thread) {
		callQueue().push(std::move(thread));
	};

	checkResults();
	checkPreparationFailures();
	checkPreparedCompletion();
	checkFastCallsGoOn();
	checkInterruptWhileBlocked();
	checkDiscardedStack();
	checkReusedStackCompletion();
	checkInterruptsDisabled();
	checkOriginProvenance();
	checkScopedCancellation();

	if (argc > 1 && std::strcmp(argv[1], "bench") == 0) {
		long seconds = (argc > 2) ? std::stol(argv[2]) : 5;
		size_t calls = (argc > 3) ? std::stoul(argv[3]) : static_cast<size_t>(seconds) * 1000;
		std::printf("slow call: %ld s of blocking work; %zu fast calls arriving 1 ms apart\n", seconds, calls);
		report("work in the call (before)", runLoad(false, std::chrono::seconds(seconds), calls, std::chrono::microseconds(1000)));
		report("runBlocking (after)", runLoad(true, std::chrono::seconds(seconds), calls, std::chrono::microseconds(1000)));
	}
	return 0;
}
