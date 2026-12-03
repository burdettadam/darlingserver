// Actual cleanup/startup/Server scheduling bodies and optimized Thread scheduler,
// the real native WorkQueue and libsimple futex lock. The fixture supplies
// dtape objects, bootstrap service, StackPool storage, logging and surrounding
// Process/Call layouts; this is not a guest/XNU or production StackPool run.
#ifdef DSERVER_ASAN
#undef DSERVER_ASAN
#endif
#define DSERVER_ASAN 0
#define KERNEL_CLEANUP_CONTROL 1
#include "microthread_stubs.hpp"
#include <chrono>
#include <new>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

static std::atomic<bool> denyAllAllocations{false};
static thread_local unsigned failAllocation = 0;
void* operator new(std::size_t size) {
	if (denyAllAllocations || (failAllocation && --failAllocation == 0)) throw std::bad_alloc();
	if (void* result = std::malloc(size ? size : 1)) return result;
	throw std::bad_alloc();
}
void* operator new[](std::size_t size) { return ::operator new(size); }
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }
void operator delete[](void* memory) noexcept { std::free(memory); }
void operator delete[](void* memory, std::size_t) noexcept { std::free(memory); }

static unsigned taskCreates = 0;
static bool refuseTask = false, refuseBootstrap = false, ownedAtCreate = false;
static std::weak_ptr<DarlingServer::Thread> createdOwner;
static std::atomic<bool> initializedOnMicrothread{false};
static void* dtape_thread_create(void*, uint64_t, void* context) {
	++taskCreates;
	auto* thread = static_cast<DarlingServer::Thread*>(context);
	createdOwner = thread->weak_from_this();
	ownedAtCreate = !createdOwner.expired();
	if (refuseTask) return nullptr;
	// Verify the entire startup/scheduling closure after this resource exists.
	// Native malloc and dtape implementation allocations are outside this test.
	denyAllAllocations = true;
	return context;
}
struct BootstrapFailure {};
static void dtape_init_in_thread() {
	initializedOnMicrothread = !!DarlingServer::Thread::currentThread();
	if (refuseBootstrap) throw BootstrapFailure();
}

#include KERNEL_CLEANUP_INC

using DarlingServer::Thread;
using DarlingServer::Process;
using DarlingServer::Server;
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
		int result = 1;
		try { result = operation(); }
		catch (...) { denyAllAllocations = false; failAllocation = 0; }
		std::_Exit(result);
	}
	int status = 0;
	pid_t waited;
	do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
	return waited == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void startupFailures() {
	bool refused = false;
	try { auto work = Thread::prepareKernelCleanup([] {}); }
	catch (const std::system_error& error) { refused = error.code().value() == EAGAIN; }
	report(refused && taskCreates == 0, "cleanup preparation refuses before the permanent worker is ready");

	unsigned failuresBeforeTask = 0;
	bool reachedSuccess = false, allClean = true;
	for (unsigned failure = 1; failure <= 64; ++failure) {
		int outcome = isolated([failure] {
			// Server-native workers and the kernel Process preexist this startup
			// operation in production too. Do not inject their separate creation.
			Server::sharedInstance(); Process::kernelProcess();
			failAllocation = failure;
			bool rejected = false;
			try { Thread::initializeKernelCleanup(); }
			catch (const std::bad_alloc&) { rejected = true; }
			denyAllAllocations = false; failAllocation = 0;
			if (rejected) return taskCreates == 0 && liveFixtureStacks == 0 && createdOwner.expired() ? 0 : 1;
			return taskCreates == 1 && ownedAtCreate && initializedOnMicrothread && !createdOwner.expired() ? 77 : 1;
		});
		if (outcome == 77) { reachedSuccess = true; break; }
		if (outcome != 0) { allClean = false; break; }
		++failuresBeforeTask;
	}
	report(allClean && reachedSuccess && failuresBeforeTask >= 5,
		"every injected startup allocation fails before dtape acquisition and releases its ordinary stack/owner state");
	report(reachedSuccess, "successful startup creates an owned dtape context and parks with all later C++ allocations denied");

	report(isolated([] {
		Server::sharedInstance(); Process::kernelProcess();
		refuseTask = true;
		bool rejected = false;
		try { Thread::initializeKernelCleanup(); }
		catch (const std::system_error& error) { rejected = error.code().value() == ENOMEM; }
		return rejected && taskCreates == 1 && ownedAtCreate && createdOwner.expired() && liveFixtureStacks == 0 ? 0 : 1;
	}) == 0, "a NULL bootstrap thread leaves no raw context or prepared stack behind");
	report(isolated([] {
		Server::sharedInstance(); Process::kernelProcess();
		refuseBootstrap = true;
		bool rejected = false, admissionRefused = false;
		try { Thread::initializeKernelCleanup(); }
		catch (const BootstrapFailure&) { rejected = true; }
		denyAllAllocations = false;
		try { auto work = Thread::prepareKernelCleanup([] {}); }
		catch (const std::system_error& error) { admissionRefused = error.code().value() == EAGAIN; }
		return rejected && admissionRefused && !createdOwner.expired() && initializedOnMicrothread ? 0 : 1;
	}) == 0, "bootstrap failure reaches startup while its existing raw context remains owned and registration stays unavailable");
	std::printf("startup allocation refusals exercised: %u\n", failuresBeforeTask);
}

static void dispatchControl() {
	report(isolated([] {
		Server::sharedInstance(); Process::kernelProcess();
		Thread::initializeKernelCleanup();
		denyAllAllocations = false;
		std::atomic<unsigned> completed{0};
		std::atomic<bool> parked{false}, resumed{false};
		std::shared_ptr<Thread> blocked;
		libsimple_lock_t gate;
		libsimple_lock_init(&gate);
		auto retained = std::make_shared<int>(17);
		std::weak_ptr<int> lifetime = retained;
		auto first = Thread::prepareKernelCleanup([&] {
			blocked = Thread::currentThread();
			libsimple_lock_lock(&gate);
			parked.store(true, std::memory_order_release);
			blocked->suspend(nullptr, &gate);
			resumed = true;
			++completed;
		});
		auto second = Thread::prepareKernelCleanup([&, retained] { if (*retained == 17) ++completed; });
		auto third = Thread::prepareKernelCleanup([&] { ++completed; });
		retained.reset();
		denyAllAllocations = true;
		Thread::postKernelCleanup(std::move(first));
		if (!waitFor([&] { return parked.load(std::memory_order_acquire); })) return 1;
		// This lock is released by the real Thread::doWork only after parking.
		libsimple_lock_lock(&gate);
		libsimple_lock_unlock(&gate);
		Thread::postKernelCleanup(std::move(second));
		Thread::postKernelCleanup(std::move(third));
		if (lifetime.expired() || completed != 0) return 1;
		// Exercise the actual dtape-hook route too: Thread::resume, actual
		// Server::scheduleThread, and WorkQueue::pushPrepared, not just post().
		blocked->resume();
		bool done = waitFor([&] { return completed == 3; });
		denyAllAllocations = false;
		if (!done || !resumed || !lifetime.expired()) return 1;
		bool prepareFailed = false;
		failAllocation = 1;
		try { auto work = Thread::prepareKernelCleanup([] {}); }
		catch (const std::bad_alloc&) { prepareFailed = true; }
		failAllocation = 0;
		auto final = Thread::prepareKernelCleanup([&] { ++completed; });
		denyAllAllocations = true;
		Thread::postKernelCleanup(std::move(final));
		bool recovered = waitFor([&] { return completed == 4; });
		denyAllAllocations = false;
		return prepareFailed && recovered ? 0 : 1;
	}) == 0, "prepared posts, queued owner lifetime, lock suspension, resume wake and later reuse survive complete C++ allocation denial");
}

int main() {
	alarm(30);
	startupFailures();
	dispatchControl();
	std::printf("%u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
