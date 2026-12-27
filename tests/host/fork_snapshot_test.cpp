// Compile the real Process capture and locked task copy. Only the task locks,
// task container, reference accounting and kernel-work scheduler are stand-ins.
#include <darlingserver/process.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/fork-reservation.hpp>
#include <darlingserver/rpc-supplement.h>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <functional>
#include <map>
#include <new>
#include <system_error>
#include <sys/wait.h>
#include <unistd.h>

using namespace DarlingServer;
static bool denyAllocations = false;
static unsigned allocationCountdown = 0;
void* operator new(std::size_t size) {
	if (denyAllocations || (allocationCountdown && --allocationCountdown == 0)) {
		denyAllocations = true;
		throw std::bad_alloc();
	}
	if (void* value = std::malloc(size ? size : 1)) return value;
	throw std::bad_alloc();
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, std::size_t) noexcept { std::free(value); }
static std::map<dtape_task_t*, int> references;
static std::vector<std::function<void()>> kernelWork;
// A bounded stand-in for the separately tested prepared cleanup dispatcher.
// Only posting uses this fixed storage; preparation allocates normally.
static std::array<std::unique_ptr<PreparedKernelWork>, 16> preparedWork;
static bool cleanupReady = true;
static bool inKernel = false;
static unsigned retains = 0, releases = 0;
static int failures;
#define CHECK(c, text) do { bool ok = (c); std::printf("%s %s\n", ok ? "PASS" : "FAIL", text); if (!ok) ++failures; } while (0)

const security_token_t KERNEL_SECURITY_TOKEN = {{0, 1}};
const audit_token_t KERNEL_AUDIT_TOKEN = {{0}};
extern "C" void dtape_sq_task_tokens_changed(dtape_task_t*) {}
extern "C" void dtape_task_retain(dtape_task_t* task) { ++retains; ++references[task]; }
extern "C" void dtape_task_release(dtape_task_t* task) {
	if (!inKernel || references[task] <= 0) std::abort();
	++releases;
	--references[task];
}
void Thread::kernelAsync(std::function<void()> work) { kernelWork.push_back(std::move(work)); }
std::unique_ptr<PreparedKernelWork> Thread::prepareKernelCleanup(std::function<void()> work) {
	if (!cleanupReady) throw std::system_error(EAGAIN, std::generic_category());
	return std::make_unique<PreparedKernelWork>(std::move(work));
}
void Thread::postKernelCleanup(std::unique_ptr<PreparedKernelWork> work) noexcept {
	if (!work) return;
	for (auto& slot : preparedWork) {
		if (!slot) { slot = std::move(work); return; }
	}
	std::terminate();
}
void Thread::runPrepared(std::unique_ptr<PreparedKernelWork> work) { work->_function(); }
static size_t pendingKernelWork() {
	size_t count = kernelWork.size();
	for (auto& slot : preparedWork) if (slot) ++count;
	return count;
}
static void drainKernelWork() {
	inKernel = true;
	while (!kernelWork.empty()) {
		auto work = std::move(kernelWork.back()); kernelWork.pop_back(); work();
	}
	for (auto& slot : preparedWork) if (slot) Thread::runPrepared(std::move(slot));
	inKernel = false;
}

template<class Operation> static int isolated(Operation operation) {
	std::fflush(nullptr);
	pid_t child = fork();
	if (child < 0) return -1;
	if (!child) {
		alarm(4);
		std::set_terminate([] { std::_Exit(73); });
		retains = releases = 0;
		int result = 1;
		try { result = operation(); }
		catch (...) { denyAllocations = false; allocationCountdown = 0; }
		std::_Exit(result);
	}
	int status = 0;
	pid_t waited;
	do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
	int result = waited == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
	if (result != 0 && result != 11 && result != 77) std::printf("snapshot child outcome: %d\n", result);
	return result;
}

struct CaptureFixture {
	dtape_task_t task{};
	std::shared_ptr<Process> parent;
	CaptureFixture() {
		pthread_mutex_init(&task.xnu_task.lock, nullptr);
		task.credentials = {501, 0, 0, 20, 80, 80};
		references[&task] = 1;
		parent = std::make_shared<Process>();
		parent->_dtapeTask = &task;
		parent->_groups = {20, 80};
	}
	~CaptureFixture() { pthread_mutex_destroy(&task.xnu_task.lock); }
};

static void failureControls() {
	CHECK(isolated([] {
		CaptureFixture fixture;
		std::shared_ptr<const ForkCredentials> captured;
		cleanupReady = false;
		bool refused = false;
		try { fixture.parent->tryCaptureForkCredentials(captured); }
		catch (const std::system_error& error) { refused = error.code().value() == EAGAIN; }
		return refused && !captured && retains == 0 && references[&fixture.task] == 1 && !pendingKernelWork() ? 0 : 1;
	}) == 0, "unavailable prepared cleanup refuses capture before taking a task reference");

	unsigned refusals = 0, retainedFailures = 0;
	bool clean = true, reachedSuccess = false;
	for (unsigned failure = 1; failure <= 32; ++failure) {
		int result = isolated([failure] {
			CaptureFixture fixture;
			std::shared_ptr<const ForkCredentials> captured;
			allocationCountdown = failure;
			bool failed = false;
			try { fixture.parent->tryCaptureForkCredentials(captured); }
			catch (const std::bad_alloc&) { failed = true; }
			allocationCountdown = 0;
			if (!failed) {
				denyAllocations = false;
				captured.reset(); drainKernelWork();
				return references[&fixture.task] == 1 ? 77 : 1;
			}
			const bool retained = retains != 0;
			if (captured || references[&fixture.task] != (retained ? 2 : 1) || pendingKernelWork() != (retained ? 1 : 0)) return 1;
			// Denial stays active while the failure's prepared release executes.
			drainKernelWork();
			if (references[&fixture.task] != 1 || releases != retains || pendingKernelWork()) return 1;
			bool processUnlocked = fixture.parent->_rwlock.try_lock();
			if (processUnlocked) fixture.parent->_rwlock.unlock();
			bool taskUnlocked = pthread_mutex_trylock(&fixture.task.xnu_task.lock) == 0;
			if (taskUnlocked) pthread_mutex_unlock(&fixture.task.xnu_task.lock);
			if (!processUnlocked || !taskUnlocked) return 1;
			denyAllocations = false;
			if (fixture.parent->tryCaptureForkCredentials(captured) != 0 || !captured) return 1;
			captured.reset(); drainKernelWork();
			return references[&fixture.task] == 1 && releases == retains ? (retained ? 11 : 0) : 1;
		});
		if (result == 77) { reachedSuccess = true; break; }
		if (result != 0 && result != 11) { clean = false; break; }
		++refusals;
		if (result == 11) ++retainedFailures;
	}
	std::printf("snapshot allocation refusals: %u; after native retention: %u\n", refusals, retainedFailures);
	CHECK(clean && reachedSuccess && retainedFailures >= 2 && refusals > retainedFailures,
		"all capture allocation failures preserve ownership, release under persistent denial, unlock and permit retry");

	CHECK(isolated([] {
		CaptureFixture fixture;
		std::shared_ptr<const ForkCredentials> captured;
		if (fixture.parent->tryCaptureForkCredentials(captured) != 0) return 1;
		dtape_task_retain(&fixture.task); // An independent native owner's reference.
		fixture.parent->_dead = true;
		inKernel = true; dtape_task_release(&fixture.task); inKernel = false;
		std::weak_ptr<Process> context = fixture.parent;
		fixture.parent.reset();
		denyAllocations = true;
		captured.reset();
		if (context.expired() || references[&fixture.task] != 2 || pendingKernelWork() != 1) return 1;
		drainKernelWork();
		bool correct = context.expired() && references[&fixture.task] == 1 && !pendingKernelWork();
		inKernel = true; dtape_task_release(&fixture.task); inKernel = false;
		denyAllocations = false;
		return correct && references[&fixture.task] == 0 ? 0 : 1;
	}) == 0, "final snapshot destruction allocates nothing and releases only its task reference while preserving an independent retain");

	for (bool reverse : {false, true}) {
		CHECK(isolated([reverse] {
			CaptureFixture fixture;
			dtape_task_t replacement{};
			pthread_mutex_init(&replacement.xnu_task.lock, nullptr);
			references[&replacement] = 1;
			std::shared_ptr<const ForkCredentials> first, second;
			if (fixture.parent->tryCaptureForkCredentials(first) != 0) return 1;
			fixture.parent->_dtapeTask = &replacement;
			if (fixture.parent->tryCaptureForkCredentials(second) != 0) return 1;
			fixture.parent->_dead = true;
			inKernel = true; dtape_task_release(&fixture.task); dtape_task_release(&replacement); inKernel = false;
			std::weak_ptr<Process> context = fixture.parent;
			fixture.parent.reset();
			denyAllocations = true;
			(reverse ? second : first).reset();
			drainKernelWork();
			if (context.expired() || references[reverse ? &replacement : &fixture.task] != 0 ||
				references[reverse ? &fixture.task : &replacement] != 1) return 1;
			(reverse ? first : second).reset();
			drainKernelWork();
			denyAllocations = false;
			pthread_mutex_destroy(&replacement.xnu_task.lock);
			return context.expired() && references[&fixture.task] == 0 && references[&replacement] == 0 ? 0 : 1;
		}) == 0, reverse ? "replacement snapshot can retire first without releasing the predecessor's task" :
			"predecessor snapshot can retire first without releasing the replacement's task");
	}
}

// Force a real ID/taint transition at the first unlock, before Process finishes
// assembling its snapshot. Reading taint in a separate lock epoch would combine
// the old IDs with this new taint. No shared-queue checkpoint is involved.
static unsigned epochChanges;
static void changeCredentialsAtUnlock(void* context) {
	auto task = static_cast<dtape_task_t*>(context);
	task->xnu_task.after_unlock = nullptr;
	dtape_credentials_t result;
	if (dtape_task_credentials(task, dserver_credential_seteuid, 502, 0, &result) != dtape_credential_success) std::abort();
	++epochChanges;
}

int main() {
	setvbuf(stdout, nullptr, _IOLBF, 0);
	alarm(10);
	dtape_task_t task = {}, replacement = {};
	pthread_mutex_init(&task.xnu_task.lock, nullptr);
	pthread_mutex_init(&replacement.xnu_task.lock, nullptr);
	task.credentials = {501, 0, 0, 20, 80, 80};
	task.xnu_task.sec_token = {{0, 80}};
	task.xnu_task.audit_token = {{501, 0, 80, 501, 20, 32, 77, 88}};
	references[&task] = 1;
	auto parent = std::make_shared<Process>();
	parent->_dtapeTask = &task;
	parent->_groups = {20, 80};
	parent->_memoryMode = SupervisorMemoryMode::IndependentReadWrite;
	std::shared_ptr<const ForkCredentials> captured;
	task_lock(&task.xnu_task);
	CHECK(parent->tryCaptureForkCredentials(captured) == -EAGAIN && !captured && references[&task] == 1 && !pendingKernelWork(),
		"a busy task returns without suspension or a retained task leak");
	task_unlock(&task.xnu_task);
	bool unlocked = parent->_rwlock.try_lock();
	CHECK(unlocked, "contention does not retain the Process lock");
	if (unlocked) parent->_rwlock.unlock();
	task.xnu_task.after_unlock = changeCredentialsAtUnlock;
	task.xnu_task.after_unlock_context = &task;
	CHECK(parent->tryCaptureForkCredentials(captured) == 0 && captured && references[&task] == 2, "capture retains the exact selected task");
	CHECK(captured && captured->values.ids.real_uid == 501 && captured->values.ids.effective_uid == 0 && captured->values.ids.saved_uid == 0 &&
		captured->values.ids.real_gid == 20 && captured->values.ids.effective_gid == 80 && captured->values.ids.saved_gid == 80 &&
		captured->values.security_token[1] == 80 && captured->values.audit_token[6] == 77 && captured->values.audit_token[7] == 88 &&
		captured->groups == std::vector<uint32_t>({20, 80}), "capture preserves six IDs, both tokens and supplementary groups together");
	CHECK(epochChanges == 1 && task.credentials.effective_uid == 502 && task.credentials_tainted,
		"a real setter changes IDs and sticky taint immediately after capture unlocks");
	CHECK(captured && captured->values.ids.effective_uid == 0 && captured->tainted == false,
		"capture keeps the old ID and known untainted state from the same lock epoch");
	CHECK(captured && captured->memoryMode == SupervisorMemoryMode::IndependentReadWrite,
		"fork snapshot retains the parent's selected memory mode");
	parent->_memoryMode = SupervisorMemoryMode::WriteOnly;
	std::shared_ptr<const ForkCredentials> advanced;
	CHECK(parent->tryCaptureForkCredentials(advanced) == 0 && advanced && advanced->values.ids.effective_uid == 502 &&
		advanced->values.security_token[0] == 502 && advanced->values.audit_token[1] == 502 && advanced->tainted == true,
		"a later capture gets the new ID, both updated tokens and known tainted state");
	CHECK(advanced && advanced->memoryMode == SupervisorMemoryMode::WriteOnly &&
		captured->memoryMode == SupervisorMemoryMode::IndependentReadWrite,
		"a later parent selection cannot change an issued fork snapshot");
	advanced.reset();
	drainKernelWork();
	{
		std::unique_lock lock(parent->_rwlock);
		parent->_groups = {21};
		parent->_dtapeTask = &replacement;
		parent->_dead = true;
	}
	CHECK(captured && captured->parentTask.get() == &task && captured->values.ids.effective_uid == 0 &&
		captured->values.security_token[0] == 0 && captured->values.audit_token[1] == 0 && captured->groups == std::vector<uint32_t>({20, 80}) &&
		captured->tainted == false, "later credential, taint, group and task replacement cannot alter the captured state");
	std::shared_ptr<const ForkCredentials> denied;
	CHECK(parent->tryCaptureForkCredentials(denied) == -ESRCH && !denied, "an already-dead parent cannot issue another snapshot");
	// Model the Process releasing its old task after death or replacement.
	inKernel = true; dtape_task_release(&task); inKernel = false;
	std::weak_ptr<Process> context = parent;
	parent.reset();
	CHECK(!context.expired() && references[&task] == 1, "captured state outlives its parent's registry lifetime");
	captured.reset();
	CHECK(!context.expired() && references[&task] == 1 && pendingKernelWork() == 1, "dropping the snapshot queues final release and retains Process context");
	drainKernelWork();
	CHECK(context.expired() && references[&task] == 0, "kernel work releases the retained task before its Process context");
	pthread_mutex_destroy(&task.xnu_task.lock);
	pthread_mutex_destroy(&replacement.xnu_task.lock);
	failureControls();
	std::printf("%s (%d failures)\n", failures ? "FAILED" : "OK", failures);
	return failures != 0;
}
