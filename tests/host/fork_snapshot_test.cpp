// Compile the real Process capture and locked task copy. Only the task locks,
// task container, reference accounting and kernel-work scheduler are stand-ins.
#include <darlingserver/process.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/fork-reservation.hpp>
#include <darlingserver/rpc-supplement.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <unistd.h>

using namespace DarlingServer;
static std::map<dtape_task_t*, int> references;
static std::vector<std::function<void()>> kernelWork;
static bool inKernel = false;
static int failures;
#define CHECK(c, text) do { bool ok = (c); std::printf("%s %s\n", ok ? "PASS" : "FAIL", text); if (!ok) ++failures; } while (0)

const security_token_t KERNEL_SECURITY_TOKEN = {{0, 1}};
const audit_token_t KERNEL_AUDIT_TOKEN = {{0}};
extern "C" void dtape_sq_task_tokens_changed(dtape_task_t*) {}
extern "C" void dtape_task_retain(dtape_task_t* task) { ++references[task]; }
extern "C" void dtape_task_release(dtape_task_t* task) {
	if (!inKernel || references[task] <= 0) std::abort();
	--references[task];
}
void Thread::kernelAsync(std::function<void()> work) { kernelWork.push_back(std::move(work)); }
static void drainKernelWork() {
	inKernel = true;
	while (!kernelWork.empty()) {
		auto work = std::move(kernelWork.back()); kernelWork.pop_back(); work();
	}
	inKernel = false;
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
	std::shared_ptr<const ForkCredentials> captured;
	task_lock(&task.xnu_task);
	CHECK(parent->tryCaptureForkCredentials(captured) == -EAGAIN && !captured && references[&task] == 1 && kernelWork.empty(),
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
	std::shared_ptr<const ForkCredentials> advanced;
	CHECK(parent->tryCaptureForkCredentials(advanced) == 0 && advanced && advanced->values.ids.effective_uid == 502 &&
		advanced->values.security_token[0] == 502 && advanced->values.audit_token[1] == 502 && advanced->tainted == true,
		"a later capture gets the new ID, both updated tokens and known tainted state");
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
	CHECK(!context.expired() && references[&task] == 1 && kernelWork.size() == 1, "dropping the snapshot queues final release and retains Process context");
	drainKernelWork();
	CHECK(context.expired() && references[&task] == 0, "kernel work releases the retained task before its Process context");
	pthread_mutex_destroy(&task.xnu_task.lock);
	pthread_mutex_destroy(&replacement.xnu_task.lock);
	std::printf("%s (%d failures)\n", failures ? "FAILED" : "OK", failures);
	return failures != 0;
}
