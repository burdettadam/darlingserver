// Complete production scheduler, death, release and impersonation bodies.
// Native references, logs, StackPool storage and fixed dispatch are stand-ins.
// The fixed queues make each lifetime ordering deterministic without a delay.
#ifdef DSERVER_ASAN
#undef DSERVER_ASAN
#endif
#define DSERVER_ASAN 0
#define KERNEL_CLEANUP_CONTROL 1
#define KERNEL_ASYNC_CONTROL 1
#define ORDINARY_LIFETIME_SCHEDULER_CONTROL 1
#include "microthread_stubs.hpp"
#include <array>
#include <new>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

static bool denyAllocation = false, inKernel = false, refuseGeneral = false, refuseSchedule = false;
void* operator new(std::size_t size) {
	if (denyAllocation) throw std::bad_alloc();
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
	unsigned references = 1, releases = 0;
};
static std::array<NativeRecord, 8> records;
static unsigned created = 0;
static std::function<void()> duringDying;
static bool dyingUsedLivePointer = true;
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
	dyingUsedLivePointer &= native(context).references != 0;
	if (duringDying) duringDying();
	dyingUsedLivePointer &= native(context).references != 0;
}
struct dtape_semaphore_t {};
static void dtape_semaphore_destroy(void*) { std::abort(); }
static void dtape_semaphore_up(dtape_semaphore_t*) { std::abort(); }
namespace DarlingServer {
struct KernelAsyncRunner { std::unique_ptr<PreparedKernelWork> cleanup; };
struct FixtureRegistry { bool unregisterEntry(const std::shared_ptr<Thread>&) { return false; } };
static FixtureRegistry& threadRegistry() { static FixtureRegistry registry; return registry; }
static std::array<std::unique_ptr<PreparedKernelWork>, 16> prepared;
static std::array<std::function<void()>, 16> general;
static unsigned preparedPosts = 0, generalPosts = 0;
std::unique_ptr<PreparedKernelWork> Thread::prepareKernelCleanup(std::function<void()> callback) {
	return std::make_unique<PreparedKernelWork>(std::move(callback));
}
void Thread::postKernelCleanup(std::unique_ptr<PreparedKernelWork> work) noexcept {
	if (!work) return;
	for (auto& slot : prepared) if (!slot) { slot = std::move(work); ++preparedPosts; return; }
	std::terminate();
}
void Thread::kernelAsync(std::function<void()> callback) {
	if (refuseGeneral) throw std::bad_alloc();
	for (auto& slot : general) if (!slot) { slot = std::move(callback); ++generalPosts; return; }
	std::abort();
}
void Thread::drainFixture() {
	const bool previous = inKernel; inKernel = true;
	for (;;) {
		bool ran = false;
		for (auto& slot : prepared) if (slot) { auto work = std::move(slot); work->_function(); ran = true; break; }
		if (ran) continue;
		for (auto& slot : general) if (slot) { auto work = std::move(slot); work(); ran = true; break; }
		if (!ran) break;
	}
	inKernel = previous;
}
void Server::scheduleThread(std::shared_ptr<Thread>) {
	if (refuseSchedule) throw std::bad_alloc();
	// Tests invoke doWork explicitly; ordinary queue dispatch is not qualified.
}
std::shared_ptr<Server::PreparedThread> Server::prepareThreadWake(std::shared_ptr<Thread> thread) {
	return std::make_shared<PreparedThread>(std::move(thread));
}
void Server::postThreadWake(const std::shared_ptr<PreparedThread>&) noexcept {
	// These six controls never arrange an owned pending wake. The separate
	// impersonation_admission driver uses the real prepared WorkQueue lane.
	std::abort();
}
}
#include ORDINARY_LIFETIME_SCHEDULER_INC

using DarlingServer::Thread;
static std::shared_ptr<Thread> makeThread(bool prepareRelease = true) {
	auto thread = std::make_shared<Thread>(Thread::UninitializedKernelThreadConstructorTag{});
	if (prepareRelease) {
		// Arrange a native-reference-only prepared job. Ordinary preparation and
		// semaphore ownership are exercised by ordinary_lifetime, not this seam.
		thread->_primaryRelease = Thread::prepareKernelCleanup([weak = std::weak_ptr<Thread>(thread)] {
			auto owner = weak.lock(); if (!owner) std::abort(); dtape_thread_release(owner.get());
		});
		thread->_primaryReleasePrepared = true;
	}
	auto& record = records.at(created++); record.context = thread.get(); record.owner = thread;
	thread->_dtapeThread = thread.get();
	return thread;
}
template<class Operation> static int isolated(Operation operation) {
	std::fflush(nullptr); pid_t child = fork(); if (child < 0) return -1;
	if (!child) {
		alarm(4); std::set_terminate([] { std::_Exit(73); }); bool result = false;
		try { result = operation(); } catch (...) { denyAllocation = false; }
		std::_Exit(result ? 0 : 1);
	}
	int status = 0; pid_t waited; do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
	return waited == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
static unsigned checks = 0, failures = 0;
template<class Operation> static void report(Operation operation, const char* message) {
	int status = isolated(operation); ++checks; if (status) ++failures;
	std::printf("%s %s (child=%d)\n", status ? "FAIL" : "PASS", message, status);
}
int main() {
	alarm(30);
	report([] {
		auto thread = makeThread(); auto* context = thread.get();
		thread->_activeCall = std::make_shared<DarlingServer::Call>();
		duringDying = [&] {
			thread->_activeCall.reset(); thread->_terminating = true;
			thread->_scheduleRelease(); Thread::drainFixture();
		};
		thread->notifyDead(); duringDying = {};
		bool aliveThroughNotification = dyingUsedLivePointer && native(context).references == 1;
		Thread::drainFixture(); thread.reset();
		return aliveThroughNotification && native(context).references == 0 && native(context).releases == 1 && native(context).owner.expired();
	}, "call completion cannot release the native pointer while the dying callback still uses it");
	for (bool deny : {false, true}) {
		report([deny] {
			auto thread = makeThread(); auto* context = thread.get(); bool exitedWithLivePointer = false;
			thread->onExit = [&] {
				Thread::drainFixture();
				exitedWithLivePointer = native(context).references == 1;
			};
			thread->setupKernelThread([&] {
				denyAllocation = deny;
				try { thread->notifyDead(); }
				catch (...) { std::_Exit(1); }
				Thread::drainFixture();
				// Stop the baseline before returning to an invalid native pointer.
				if (native(context).references != 1) std::_Exit(1);
			});
			thread->doWork(); Thread::drainFixture(); denyAllocation = false;
			bool releasedAfterExit = exitedWithLivePointer && native(context).releases == 1 && native(context).references == 0;
			thread.reset(); return releasedAfterExit && native(context).owner.expired();
		}, deny ? "scheduler exit posts the deferred primary release with every C++ allocation denied" :
			"a deactivated call's running scheduler retains native state through native exit and then releases once");
	}
	for (bool refuse : {false, true}) {
		report([refuse] {
			auto impersonator = std::make_shared<Thread>(Thread::UninitializedKernelThreadConstructorTag{});
			auto target = makeThread(); auto* context = target.get();
#if IMPERSONATION_SCOPED
			currentThreadVar = impersonator;
			if (refuse) target->defer(false);
			int status = impersonator->withImpersonation(target, [&] {
				target->notifyDead(); Thread::drainFixture();
				if (native(context).references != 1) std::_Exit(1);
				if (refuse) target->doWork(); // public deferral owns this wake
				refuseSchedule = refuse;
			});
			bool preserved = !refuse || target->_deferralState == Thread::DeferralState::DeferredPending;
			currentThreadVar.reset();
			Thread::drainFixture(); target.reset(); impersonator.reset();
			return status == 0 && preserved && native(context).references == 0 && native(context).releases == 1 && native(context).owner.expired();
#else
			impersonator->impersonate(target); target->notifyDead(); Thread::drainFixture();
			if (native(context).references != 1) return false;
			if (refuse) target->_deferralState = Thread::DeferralState::DeferredPending;
			refuseSchedule = refuse; bool caught = false;
			try { impersonator->impersonate(nullptr); } catch (const std::bad_alloc&) { caught = true; }
			Thread::drainFixture(); target.reset(); impersonator.reset();
			return caught == refuse && native(context).references == 0 && native(context).releases == 1 && native(context).owner.expired();
#endif
		}, refuse ?
#if IMPERSONATION_SCOPED
			"scoped impersonation preserves public deferral while posting its now-safe deferred primary release" :
#else
			"impersonation exit preserves a wake error after posting its now-safe deferred primary release" :
#endif
			"an impersonation already in progress at death retains native state until target exit");
	}
	report([] {
		auto thread = makeThread(false); auto* context = thread.get(); refuseGeneral = true; bool caught = false;
		try { thread->notifyDead(); } catch (const std::bad_alloc&) { caught = true; }
		if (!caught || native(context).references != 1) return false;
		refuseGeneral = false; thread->_scheduleRelease(); thread->_scheduleRelease();
		if (DarlingServer::generalPosts != 1) return false;
		Thread::drainFixture(); thread.reset();
		return native(context).references == 0 && native(context).releases == 1 && native(context).owner.expired();
	}, "bootstrap fallback refusal preserves ownership and a retried release is submitted only once");
	std::printf("ORDINARY_LIFETIME_SCHEDULER_RESULT checks=%u failures=%u\n", checks, failures);
	return failures ? 1 : 0;
}
