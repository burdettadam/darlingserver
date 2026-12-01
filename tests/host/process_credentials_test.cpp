// The real Process::credentials method and task-credentials.c, with the existing
// pthread task fixture. Task replacement stands in for notifyCheckin's exclusive
// Process-lock boundary; no host credentials or guest process are changed.
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/rpc-supplement.h>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <thread>
#include <unistd.h>

const security_token_t KERNEL_SECURITY_TOKEN = {{0, 1}};
const audit_token_t KERNEL_AUDIT_TOKEN = {{0}};

namespace DarlingServer {
struct Process {
	std::shared_mutex _rwlock;
	dtape_task_t* _dtapeTask;
	bool _dead = false;
	int credentials(uint32_t, uint32_t, uint32_t, dtape_credentials_t&);
};
}

static std::mutex selectionMutex;
static std::condition_variable selectionChanged;
static dtape_task_t* selectedTask;
static DarlingServer::Process* observedProcess;
static bool notificationsUnlocked = true;
static bool finalReleaseUnlocked = true;

static bool processIsUnlocked() {
	bool unlocked = false;
	// A different native thread must be able to take the exclusive lock. This
	// also detects a shared lock accidentally kept across notification/release.
	std::thread probe([&] {
		unlocked = observedProcess->_rwlock.try_lock();
		if (unlocked) observedProcess->_rwlock.unlock();
	});
	probe.join();
	return unlocked;
}

static void dtape_task_retain(dtape_task_t* task) {
	__atomic_add_fetch(&task->references, 1, __ATOMIC_RELAXED);
	{
		std::lock_guard lock(selectionMutex);
		selectedTask = task;
	}
	selectionChanged.notify_one();
}

static void dtape_task_release(dtape_task_t* task) {
	if (__atomic_sub_fetch(&task->references, 1, __ATOMIC_RELAXED) == 0 && observedProcess)
		finalReleaseUnlocked &= processIsUnlocked();
}

extern "C" void dtape_sq_task_tokens_changed(dtape_task_t* task) {
	// The real notification reacquires the task lock. An error-checking mutex
	// rejects a notification issued before the credential operation unlocks it.
	task_lock(&task->xnu_task);
	++task->notifications;
	task_unlock(&task->xnu_task);
	if (observedProcess) notificationsUnlocked &= processIsUnlocked();
}

#include PROCESS_CREDENTIALS_INC

static int failures;
#define CHECK(condition, message) do { \
	bool passed = !!(condition); \
	std::printf("%s %s\n", passed ? "PASS" : "FAIL", message); \
	if (!passed) ++failures; \
} while (0)

static void newTask(dtape_task_t& task, dtape_task_t* parent = nullptr) {
	std::memset(&task, 0, sizeof(task));
	pthread_mutexattr_t attributes;
	if (pthread_mutexattr_init(&attributes) != 0 ||
		pthread_mutexattr_settype(&attributes, PTHREAD_MUTEX_ERRORCHECK) != 0 ||
		pthread_mutex_init(&task.xnu_task.lock, &attributes) != 0) abort();
	pthread_mutexattr_destroy(&attributes);
	task.references = 1;
	dtape_task_initialize_credentials(&task, parent);
}

static bool userIdsAre(const dtape_task_t& task, uint32_t id) {
	return task.credentials.real_uid == id && task.credentials.effective_uid == id && task.credentials.saved_uid == id;
}

enum class Race { Replacement, Death, MissingTask };

static void testRetry(Race race) {
	dtape_task_t oldTask, replacement;
	newTask(oldTask);
	newTask(replacement, &oldTask);
	DarlingServer::Process process{{}, &oldTask};
	observedProcess = &process;
	{
		std::lock_guard lock(selectionMutex);
		selectedTask = nullptr;
	}

	// Force the setter to select this task while its credential lock is busy.
	// Replacement starts from the pre-transition snapshot, as in the exec race.
	task_lock(&oldTask.xnu_task);
	int status = 1;
	dtape_credentials_t result{};
	std::thread setter([&] { status = process.credentials(dserver_credential_setuid, 501, 0, result); });
	{
		std::unique_lock lock(selectionMutex);
		selectionChanged.wait(lock, [&] { return selectedTask == &oldTask; });
	}
	{
		// This must remain possible while the credential operation is waiting.
		std::unique_lock lock(process._rwlock);
		if (race == Race::Death) {
			process._dead = true;
		} else {
			process._dtapeTask = race == Race::Replacement ? &replacement : nullptr;
			dtape_task_release(&oldTask);
		}
	}
	task_unlock(&oldTask.xnu_task);
	setter.join();

	if (race == Race::Replacement) {
		CHECK(status == 0 && result.real_uid == 501 && result.effective_uid == 501 && result.saved_uid == 501,
			"a setter overlapping replacement returns its completed transition");
		CHECK(userIdsAre(replacement, 501) && userIdsAre(oldTask, 0),
			"retry changes the replacement without mutating the retired task");
		CHECK(replacement.notifications == 1 && oldTask.notifications == 0,
			"a retried transition publishes once, for the task that received it");
		CHECK(oldTask.references == 0 && replacement.references == 1,
			"retry releases the retained predecessor and the selected task reference");
	} else {
		CHECK(status == -ESRCH && userIdsAre(oldTask, 0) && oldTask.notifications == 0,
			race == Race::Death ? "exit while waiting rejects the operation without mutation" :
			"a removed task is rejected after waiting without mutation");
		CHECK(oldTask.references == (race == Race::Death ? 1U : 0U),
			"an unsuccessful retry releases its retained task reference");
	}
	observedProcess = nullptr;
	pthread_mutex_destroy(&oldTask.xnu_task.lock);
	pthread_mutex_destroy(&replacement.xnu_task.lock);
}

static void testCompletedBeforeExec() {
	dtape_task_t task, replacement;
	newTask(task);
	DarlingServer::Process process{{}, &task};
	observedProcess = &process;
	dtape_credentials_t result{};
	CHECK(process.credentials(dserver_credential_setuid, 501, 0, result) == 0,
		"an uncontended setter completes on the selected current task");
	{
		std::unique_lock lock(process._rwlock);
		newTask(replacement, &task);
		dtape_task_credentials_on_exec(&replacement);
		process._dtapeTask = &replacement;
	}
	CHECK(userIdsAre(replacement, 501), "replacement inherits a transition that completed before exec");
	CHECK(process.credentials(dserver_credential_setuid, 0, 0, result) == -EPERM && userIdsAre(replacement, 501),
		"the Process entry point retains server-side permission validation");
	CHECK(process.credentials(dserver_credential_setuid, UINT32_MAX, 0, result) == -EINVAL &&
		process.credentials(dserver_credential_setreuid, UINT32_MAX, UINT32_MAX, result) == -EOPNOTSUPP,
		"the Process entry point preserves invalid and unsupported error categories");
	observedProcess = nullptr;
	pthread_mutex_destroy(&task.xnu_task.lock);
	pthread_mutex_destroy(&replacement.xnu_task.lock);
}

int main() {
	// A regression holding the native Process lock while waiting must fail,
	// rather than hang the host test runner indefinitely.
	alarm(20);
	testRetry(Race::Replacement);
	testRetry(Race::Death);
	testRetry(Race::MissingTask);
	testCompletedBeforeExec();
	CHECK(notificationsUnlocked, "token notification runs after releasing task and Process locks");
	CHECK(finalReleaseUnlocked, "final task release runs after releasing the Process lock");
	std::printf("%s (%d failures)\n", failures ? "FAILED" : "OK", failures);
	return failures != 0;
}
