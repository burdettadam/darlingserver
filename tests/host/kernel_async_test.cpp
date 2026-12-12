// Actual async, cleanup, scheduler, termination and Server scheduling bodies.
// Native WorkQueue and libsimple locks are real. dtape objects, logging,
// StackPool storage and surrounding Process/Call/registry services are stand-ins.
#ifdef DSERVER_ASAN
#undef DSERVER_ASAN
#endif
#define DSERVER_ASAN 0
#define KERNEL_CLEANUP_CONTROL 1
#define KERNEL_ASYNC_CONTROL 1
#include "microthread_stubs.hpp"
#include <array>
#include <chrono>
#include <new>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

static std::atomic<bool> denyAllocations{false};
static thread_local unsigned failAllocation = 0;
void* operator new(std::size_t size) {
	if (denyAllocations || (failAllocation && --failAllocation == 0)) throw std::bad_alloc();
	if (void* result = std::malloc(size ? size : 1)) return result;
	throw std::bad_alloc();
}
void* operator new[](std::size_t size) { return ::operator new(size); }
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, std::size_t) noexcept { std::free(value); }
void operator delete[](void* value) noexcept { std::free(value); }
void operator delete[](void* value, std::size_t) noexcept { std::free(value); }

struct NativeRecord {
	void* context = nullptr;
	std::weak_ptr<DarlingServer::Thread> owner;
	std::atomic<unsigned> references{0};
};
static std::array<NativeRecord, 512> nativeRecords;
static std::atomic<unsigned> nativeCreates{0}, nativeReleases{0};
static std::atomic<unsigned> unownedNativeCreates{0};
static bool refuseNative = false, denyAfterNative = false;
static std::atomic<bool> releaseOnMicrothread{true};

static NativeRecord& nativeRecord(void* context) {
	for (unsigned index = 0; index < nativeCreates.load(); ++index)
		if (nativeRecords[index].context == context && nativeRecords[index].references) return nativeRecords[index];
	std::abort();
}
static void* dtape_thread_create(void*, uint64_t, void* context) {
	auto* thread = static_cast<DarlingServer::Thread*>(context);
	if (refuseNative) return nullptr;
	unsigned index = nativeCreates.load();
	if (index >= nativeRecords.size()) std::abort();
	auto& record = nativeRecords[index];
	record.context = context;
	record.owner = thread->weak_from_this();
	// Retain the historical unowned-at-acquisition observation, without
	// preventing its later normal execution from reaching common controls.
	if (record.owner.expired()) ++unownedNativeCreates;
	record.references = 1;
	nativeCreates.store(index + 1, std::memory_order_release);
	if (denyAfterNative) denyAllocations = true;
	return context;
}
static void dtape_thread_release(void* context) {
	if (!DarlingServer::Thread::currentThread()) releaseOnMicrothread = false;
	auto& record = nativeRecord(context);
	++nativeReleases;
	if (--record.references == 0) static_cast<DarlingServer::Thread*>(context)->_dispose(context);
}
static void dtape_thread_dying(void*) {}
static void dtape_init_in_thread() {}

// Only the historical implementation uses this semaphore service. Waiting
// parks the actual fixture microthread and waking uses the actual resume path.
struct dtape_semaphore_t {
	libsimple_lock_t lock;
	unsigned count;
	std::array<DarlingServer::Thread*, 512> waiters{};
	unsigned waiting = 0;
	explicit dtape_semaphore_t(unsigned value): count(value) { libsimple_lock_init(&lock); }
};
static dtape_semaphore_t* dtape_semaphore_create(void*, unsigned count) { return new dtape_semaphore_t(count); }
static bool dtape_semaphore_down_simple(dtape_semaphore_t* semaphore) {
	libsimple_lock_lock(&semaphore->lock);
	if (semaphore->count) {
		--semaphore->count;
		libsimple_lock_unlock(&semaphore->lock);
		return true;
	}
	auto* thread = DarlingServer::Thread::currentThread().get();
	if (semaphore->waiting == semaphore->waiters.size()) std::abort();
	semaphore->waiters[semaphore->waiting++] = thread;
	thread->suspend(nullptr, &semaphore->lock);
	return true;
}
static void dtape_semaphore_up(dtape_semaphore_t* semaphore) {
	DarlingServer::Thread* thread = nullptr;
	libsimple_lock_lock(&semaphore->lock);
	if (semaphore->waiting) {
		thread = semaphore->waiters[0];
		for (unsigned index = 1; index < semaphore->waiting; ++index)
			semaphore->waiters[index - 1] = semaphore->waiters[index];
		--semaphore->waiting;
	} else ++semaphore->count;
	libsimple_lock_unlock(&semaphore->lock);
	if (thread) thread->resume();
}
static void dtape_semaphore_destroy(void* semaphore) { delete static_cast<dtape_semaphore_t*>(semaphore); }
namespace DarlingServer {
struct FixtureRegistry { bool unregisterEntry(const std::shared_ptr<Thread>&) { return false; } };
static FixtureRegistry& threadRegistry() { static FixtureRegistry registry; return registry; }
}

#include KERNEL_ASYNC_INC

using DarlingServer::Thread;
using DarlingServer::Server;
using DarlingServer::Process;
static unsigned checks = 0, failures = 0;
static void report(bool value, const char* description) {
	++checks;
	if (!value) ++failures;
	std::printf("%s %s\n", value ? "PASS" : "FAIL", description);
	std::fflush(stdout);
}
template<class Predicate> static bool waitFor(Predicate predicate) {
	const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
	while (!predicate()) {
		if (std::chrono::steady_clock::now() >= until) return false;
		std::this_thread::sleep_for(std::chrono::milliseconds(1));
	}
	return true;
}
template<class Operation> static int isolated(Operation operation) {
	std::fflush(nullptr);
	pid_t child = fork();
	if (child < 0) return -1;
	if (!child) {
		alarm(6);
		std::set_terminate([] { std::_Exit(73); });
		int result = 1;
		try { result = operation(); }
		catch (...) { denyAllocations = false; failAllocation = 0; }
		std::_Exit(result);
	}
	int status = 0;
	pid_t waited;
	do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
	return waited == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
static void initialize() {
	Server::sharedInstance();
	Process::kernelProcess();
	Thread::initializeKernelCleanup();
}

static void admissionControls() {
	report(isolated([] {
		Server::sharedInstance(); Process::kernelProcess();
		bool refused = false;
		try { Thread::kernelAsync([] {}); }
		catch (const std::system_error& error) { refused = error.code().value() == EAGAIN; }
		return refused && nativeCreates == 0 && liveFixtureStacks == 0 ? 0 : 1;
	}) == 0, "submission before cleanup readiness rejects without native context acquisition");

	unsigned refusedAllocations = 0;
	bool allClean = true, reachedSuccess = false;
	for (unsigned failure = 1; failure <= 64; ++failure) {
		int outcome = isolated([failure] {
			initialize();
			const unsigned resources = nativeCreates, stacks = liveFixtureStacks;
			std::atomic<unsigned> executed{0}, retried{0};
			failAllocation = failure;
			bool rejected = false;
			try { Thread::kernelAsync([&] { ++executed; }); }
			catch (const std::bad_alloc&) { rejected = true; }
			failAllocation = 0;
			if (!rejected) return waitFor([&] { return executed == 1; }) ? 77 : 1;
			if (nativeCreates != resources || liveFixtureStacks != stacks || executed != 0) return 1;
			Thread::kernelAsync([&] { ++retried; });
			return waitFor([&] { return retried == 1; }) && executed == 0 ? 0 : 1;
		});
		if (outcome == 77) { reachedSuccess = true; break; }
		if (outcome != 0) { allClean = false; break; }
		++refusedAllocations;
	}
	std::printf("admission allocation refusals exercised: %u\n", refusedAllocations);
	report(allClean && reachedSuccess && refusedAllocations >= 5,
		"every admission allocation refusal releases owners and locks, accepts no job, and permits retry");

	report(isolated([] {
		initialize();
		const unsigned resources = nativeCreates, stacks = liveFixtureStacks;
		refuseNative = true;
		bool rejected = false;
		std::atomic<unsigned> rejectedJob{0}, retry{0};
		try { Thread::kernelAsync([&] { ++rejectedJob; }); }
		catch (const std::system_error& error) { rejected = error.code().value() == ENOMEM; }
		refuseNative = false;
		if (!rejected || nativeCreates != resources || liveFixtureStacks != stacks) return 1;
		Thread::kernelAsync([&] { ++retry; });
		return waitFor([&] { return retry == 1; }) && rejectedJob == 0 ? 0 : 1;
	}) == 0, "NULL native creation leaves no accepted job or resource and later submission recovers");

	report(isolated([] {
		initialize();
		std::atomic<unsigned> completed{0};
		denyAfterNative = true;
		Thread::kernelAsync([&] { ++completed; });
		bool first = waitFor([&] { return completed == 1; });
		// The runner announces idle while parking under the admission lock.
		// Wait via native task exit, not an arbitrary delay or a second runner.
#if KERNEL_ASYNC_PREPARED
		bool idle = waitFor([] {
			KernelAsyncLock lock;
			return !!kernelAsyncState.idle;
		});
#else
		bool idle = first;
#endif
		Thread::kernelAsync([&] { ++completed; });
		bool second = waitFor([&] { return completed == 2; });
		denyAllocations = false;
		return first && idle && second && nativeCreates == 2 && unownedNativeCreates == 0 ? 0 : 1;
	}) == 0, "native acquisition, accepted startup and idle reuse need no further C++ allocation");
}

struct CopyFailure {};
struct NoCopyAfterSubmission {
	std::atomic<unsigned>* calls;
	bool* forbidCopy;
	std::array<unsigned, 32> payload{};
	NoCopyAfterSubmission(std::atomic<unsigned>* count, bool* forbid): calls(count), forbidCopy(forbid) {}
	NoCopyAfterSubmission(const NoCopyAfterSubmission& other): calls(other.calls), forbidCopy(other.forbidCopy) {
		if (*forbidCopy) throw CopyFailure();
	}
	void operator()() const { ++*calls; }
};

static void dispatchControls() {
	report(isolated([] {
		initialize();
		std::atomic<unsigned> calls{0};
		bool forbid = false;
		std::function<void()> work = NoCopyAfterSubmission(&calls, &forbid);
		forbid = true;
		Thread::kernelAsync(std::move(work));
		return waitFor([&] { return calls == 1; }) ? 0 : 1;
	}) == 0, "submission and dispatch move a callback whose copy constructor would throw");

	report(isolated([] {
		initialize();
		std::atomic<unsigned> completed{0};
		struct ReenterOnRelease {
			std::atomic<unsigned>* completed;
			~ReenterOnRelease() {
				Thread::kernelAsync([count = completed] { ++*count; });
			}
		};
		auto owner = std::make_shared<ReenterOnRelease>();
		owner->completed = &completed;
		std::function<void()> work = [owner] {};
		owner.reset();
		Thread::kernelAsync(std::move(work));
		return waitFor([&] { return completed == 1; }) ? 0 : 1;
	}) == 0, "last callback-capture destruction can submit new work outside the admission lock");

	report(isolated([] {
		initialize();
		std::atomic<bool> parked{false}, resumed{false}, dependent{false};
		libsimple_lock_t gate;
		libsimple_lock_init(&gate);
		std::weak_ptr<Thread> blocked;
		Thread::kernelAsync([&] {
			auto self = Thread::currentThread();
			blocked = self;
			libsimple_lock_lock(&gate);
			parked.store(true, std::memory_order_release);
			self->suspend(nullptr, &gate);
			resumed = true;
		});
		if (!waitFor([&] { return parked.load(std::memory_order_acquire); })) return 1;
		libsimple_lock_lock(&gate); libsimple_lock_unlock(&gate);
		Thread::kernelAsync([&] {
			dependent = true;
			blocked.lock()->resume();
		});
		return waitFor([&] { return resumed && dependent; }) ? 0 : 1;
	}) == 0, "a suspended general job can depend on another general job without blocking the cleanup lane");

	report(isolated([] {
		initialize();
		std::array<std::atomic<unsigned>, 100> executions{};
		std::array<std::thread, 4> producers;
		for (unsigned producer = 0; producer < producers.size(); ++producer) {
			producers[producer] = std::thread([&, producer] {
				for (unsigned item = producer; item < executions.size(); item += producers.size())
					Thread::kernelAsync([&, item] { ++executions[item]; });
			});
		}
		for (auto& producer : producers) producer.join();
		return waitFor([&] {
			for (auto& count : executions) if (count != 1) return false;
			return true;
		}) ? 0 : 1;
	}) == 0, "concurrent native submitters execute each accepted callback exactly once");
}

static void temporaryRetirement(unsigned logFailure) {
	report(isolated([logFailure] {
		initialize();
		fixtureLogFailure = logFailure;
		if (logFailure) {
			// A failed admission destroys its unpublished owner too. Optional
			// diagnostics must not replace that error or prevent stack return.
			refuseNative = true;
			bool refused = false;
			try { Thread::kernelAsync([] {}); }
			catch (const std::system_error& error) { refused = error.code().value() == ENOMEM; }
			refuseNative = false;
			if (!refused || nativeCreates != 1 || liveFixtureStacks != 1 || fixtureLogFailures == 0) return 1;
		}
		struct Gate {
			libsimple_lock_t lock;
			std::atomic<bool> parked{false}, resumed{false};
			std::weak_ptr<Thread> owner;
		};
		std::array<Gate, 12> gates;
		for (auto& gate : gates) {
			libsimple_lock_init(&gate.lock);
			Thread::kernelAsync([&gate] {
				auto self = Thread::currentThread();
				gate.owner = self;
				libsimple_lock_lock(&gate.lock);
				gate.parked.store(true, std::memory_order_release);
				self->suspend(nullptr, &gate.lock);
				gate.resumed = true;
			});
			if (!waitFor([&] { return gate.parked.load(std::memory_order_acquire); })) return 1;
			libsimple_lock_lock(&gate.lock); libsimple_lock_unlock(&gate.lock);
		}
		if (nativeCreates != 13) return 1; // cleanup + ten permanent + two temporary
		auto* retained = gates[11].owner.lock().get();
		++nativeRecord(retained).references;
		denyAllocations = true;
		for (auto& gate : gates) gate.owner.lock()->resume();
		bool finished = waitFor([&] {
			for (auto& gate : gates) if (!gate.resumed) return false;
			return nativeReleases == 2;
		});
		bool firstRetired = waitFor([&] { return gates[10].owner.expired(); });
		if (!finished || !firstRetired || gates[11].owner.expired() || nativeRecord(retained).references != 1) return 1;
		Thread::kernelAsync([retained] { dtape_thread_release(retained); });
		bool finalRetired = waitFor([&] { return gates[11].owner.expired(); });
		denyAllocations = false;
		for (unsigned index = 0; index < 10; ++index) if (gates[index].owner.expired()) return 1;
		return finalRetired && waitFor([] { return liveFixtureStacks == 11; }) && nativeReleases == 3 && nativeCreates == 13 &&
			releaseOnMicrothread && (!logFailure || fixtureLogFailures >= 3) ? 0 : 1;
	}) == 0, logFailure == 1 ? "diagnostic stream-construction failures cannot prevent admission rollback or temporary retirement" :
		logFailure == 2 ? "diagnostic formatting failures cannot prevent admission rollback or temporary retirement" :
		"temporary workers retire without allocation or self-cycles and extra native retention delays exact final disposal");
}

static void exceptionControls() {
	extern int kernelSyncLifetimeControl();
	report(isolated([] { return kernelSyncLifetimeControl(); }) == 0,
		"kernelSync finishes notification before the native caller can destroy its completion state");
	report(isolated([] {
		initialize();
		bool ran = false;
		Thread::kernelSync([&] { ran = !!Thread::currentThread(); });
		bool caught = false;
		try { Thread::kernelSync([] { throw 42; }); }
		catch (int value) { caught = value == 42; }
		unsigned after = 0;
		Thread::kernelSync([&] { ++after; });
		return ran && caught && after == 1 ? 0 : 1;
	}) == 0, "kernelSync signals completion, rethrows the original callback exception, and permits subsequent work");

	report(isolated([] {
		initialize();
		std::atomic<bool> refused{false};
		Thread::kernelAsync([&] {
			try { Thread::kernelSync([] {}); }
			catch (const std::logic_error&) { refused = true; }
		});
		return waitFor([&] { return refused.load(); }) ? 0 : 1;
	}) == 0, "kernelSync refuses a microthread caller before a native blocking wait");

	for (unsigned loggingFailure = 0; loggingFailure != 3; ++loggingFailure) {
		report(isolated([loggingFailure] {
			initialize();
			auto owner = std::make_shared<int>(7);
			std::weak_ptr<int> lifetime = owner;
			fixtureLogFailure = loggingFailure;
			Thread::kernelAsync([owner = std::move(owner)] { throw 42; });
			if (!waitFor([&] { return lifetime.expired(); })) return 1;
			fixtureLogFailure = 0;
			std::atomic<unsigned> after{0};
			Thread::kernelAsync([&] { ++after; });
			return waitFor([&] { return after == 1; }) ? 0 : 1;
		}) == 0, "a throwing async callback releases its owner and permits subsequent work even when diagnostic logging fails");
	}

	report(isolated([] {
		initialize();
		bool refused = false;
		try { Thread::kernelAsync({}); }
		catch (const std::invalid_argument&) { refused = true; }
		return refused && nativeCreates == 1 ? 0 : 1;
	}) == 0, "empty async callbacks are rejected before admission");
}

int main() {
	alarm(90);
	admissionControls();
	dispatchControls();
	temporaryRetirement(0);
	temporaryRetirement(1);
	temporaryRetirement(2);
	exceptionControls();
	std::printf("KERNEL_ASYNC_RESULT checks=%u failures=%u\n", checks, failures);
	return failures ? 1 : 0;
}
