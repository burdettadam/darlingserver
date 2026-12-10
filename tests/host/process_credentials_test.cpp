// The real Process credential/group methods, RPCs and task-credentials.c, with the existing
// pthread task fixture. Task replacement stands in for notifyCheckin's exclusive
// Process-lock boundary; no host credentials or guest process are changed.
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/rpc.h>
#include <darlingserver/rpc-supplement.h>
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <climits>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <thread>
#include <vector>
#include <unistd.h>

const security_token_t KERNEL_SECURITY_TOKEN = {{0, 1}};
const audit_token_t KERNEL_AUDIT_TOKEN = {{0}};

namespace DarlingServer {
struct Process {
	mutable std::shared_mutex _rwlock;
	dtape_task_t* _dtapeTask;
	bool _dead = false;
	uint64_t _activeExecAttempt = 0;
	// Credential-only adapter: no selected startup or pending exec is issued.
	std::vector<uint64_t> _pendingExecAttempts;
	bool _hasSelectedStartupFilesystemLocked() const noexcept { return false; }
	std::vector<uint32_t> _groups;
	int memoryError = 0;
	unsigned reads = 0, writes = 0;
	int credentials(uint32_t, uint32_t, uint32_t, dtape_credentials_t&, bool* = nullptr);
	int guestUID(uint32_t&);
	std::vector<uint32_t> groups() const;
	int setGroups(std::vector<uint32_t>);
	bool readMemory(uintptr_t address, void* buffer, size_t length, int* error) {
		++reads;
		*error = memoryError;
		if (memoryError) return false;
		std::memcpy(buffer, reinterpret_cast<const void*>(address), length);
		return true;
	}
	bool writeMemory(uintptr_t address, const void* buffer, size_t length, int* error) {
		++writes;
		*error = memoryError;
		if (memoryError) return false;
		std::memcpy(reinterpret_cast<void*>(address), buffer, length);
		return true;
	}
};
struct Thread {
	std::shared_ptr<Process> owner;
	std::shared_ptr<Process> process() { return owner; }
};
struct Call {
	struct Groups {
		std::weak_ptr<Thread> _thread;
		decltype(dserver_rpc_call_groups_t{}.body) _body{};
		dserver_rpc_reply_groups_t reply{};
		unsigned replies = 0;
		void _sendReply(int code, uint64_t count) {
			reply.header.number = dserver_callnum_groups;
			reply.header.code = code;
			reply.body.old_group_count = count;
			++replies;
		}
		void processCall();
	};
	struct Uidgid {
		std::weak_ptr<Thread> _thread;
		struct { int new_uid = -1, new_gid = -1; } _body;
		int code = 1, uid = 1, gid = 1;
		unsigned replies = 0;
		void _sendReply(int result, int user, int group) {
			code = result; uid = user; gid = group; ++replies;
		}
		void processCall();
	};
	struct CredentialTaint {
		std::weak_ptr<Thread> _thread;
		dserver_rpc_reply_credential_taint_t reply{};
		unsigned replies = 0;
		void _sendReply(int code, uint32_t tainted) {
			reply.header.number = dserver_callnum_credential_taint;
			reply.header.code = code;
			reply.body.tainted = tainted;
			++replies;
		}
		void processCall();
	};
};
}

static_assert(dserver_callnum_credentials == 118U && dserver_callnum_credential_taint == 119U,
	"the taint query must be appended without renumbering the credential operation");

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
#include UIDGID_CALL_INC
#include GUEST_UID_INC
#include CREDENTIAL_TAINT_CALL_INC
#include PROCESS_GROUPS_INC
#include GROUPS_CALL_INC

static int failures;
static unsigned checks;
#define CHECK(condition, message) do { \
	bool passed = !!(condition); \
	++checks; \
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
enum class Operation { SetUid, SetUidPair, QueryTaint, QueryUid };

static void testRetry(Race race, Operation operation = Operation::SetUid) {
	bool query = operation == Operation::QueryTaint || operation == Operation::QueryUid;
	dtape_task_t oldTask, replacement;
	newTask(oldTask);
	newTask(replacement, &oldTask);
	if (query) {
		dtape_credentials_t values;
		if (dtape_task_credentials(&replacement, dserver_credential_setuid, 502, 0, &values) != dtape_credential_success) abort();
		replacement.notifications = 0;
	}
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
	bool tainted = race != Race::Replacement;
	uint32_t uid = UINT32_MAX;
	std::thread setter([&] {
		if (operation == Operation::QueryUid) {
			status = process.guestUID(uid);
		} else {
			status = process.credentials(query ? dserver_credential_get :
				operation == Operation::SetUidPair ? dserver_credential_setreuid : dserver_credential_setuid,
				query ? 0 : 501, operation == Operation::SetUidPair ? 501 : 0, result, &tainted);
		}
	});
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
		uint32_t expected = query ? 502 : 501;
		bool snapshot = operation == Operation::QueryUid ? uid == expected :
			result.real_uid == expected && result.effective_uid == expected && result.saved_uid == expected && tainted;
		CHECK(status == 0 && snapshot, "a retried identity query or update returns the selected replacement's state");
		CHECK(userIdsAre(replacement, expected) && userIdsAre(oldTask, 0) && !oldTask.credentials_tainted,
			"retry leaves the retired task's IDs and taint unchanged");
		CHECK(replacement.notifications == (query ? 0U : 1U) && oldTask.notifications == 0,
			"a retried query never publishes and a retried setter publishes only for its selected task");
		CHECK(oldTask.references == 0 && replacement.references == 1,
			"retry releases the retained predecessor and the selected task reference");
	} else {
		CHECK(status == -ESRCH && tainted && uid == UINT32_MAX && userIdsAre(oldTask, 0) && oldTask.notifications == 0,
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
		process.credentials(dserver_credential_setreuid, UINT32_MAX, UINT32_MAX, result) == 0 && userIdsAre(replacement, 501),
		"the Process entry point retains single-ID validation and activates the approved unchanged pair");
	observedProcess = nullptr;
	pthread_mutex_destroy(&task.xnu_task.lock);
	pthread_mutex_destroy(&replacement.xnu_task.lock);
}

static void testCredentialPairs() {
	dtape_task_t task;
	newTask(task);
	task.credentials = {501, 0, 0, 20, 0, 0};
	task.xnu_task.sec_token = {{0, 0}};
	task.xnu_task.audit_token = {{91, 0, 0, 501, 20, task.saved_pid, 92, 93}};
	DarlingServer::Process process{{}, &task};
	process._groups = {20, 80, UINT32_C(0x80000000)};
	const auto groups = process._groups;
	observedProcess = &process;
	dtape_credentials_t result{};
	bool tainted = false;
	CHECK(process.credentials(dserver_credential_setregid, UINT32_MAX, 20, result, &tainted) == 0 &&
		result.real_gid == 20 && result.effective_gid == 20 && result.saved_gid == 20 && tainted,
		"Process group pair commits its saved-ID transition with the credential and taint snapshot");
	CHECK(process.credentials(dserver_credential_setreuid, UINT32_MAX, 501, result, &tainted) == 0 &&
		userIdsAre(task, 501) && tainted && process._groups == groups && task.notifications == 2,
		"Process UID pair permanently drops root while preserving supplementary groups");
	const dtape_credentials_t before = task.credentials;
	const security_token_t security = task.xnu_task.sec_token;
	const audit_token_t audit = task.xnu_task.audit_token;
	CHECK(process.credentials(dserver_credential_seteuid, 0, 0, result) == -EPERM &&
		process.credentials(dserver_credential_setreuid, 0, 501, result) == -EPERM &&
		process.credentials(dserver_credential_setregid, 20, 0, result) == -EPERM &&
		std::memcmp(&task.credentials, &before, sizeof(before)) == 0 &&
		std::memcmp(&task.xnu_task.sec_token, &security, sizeof(security)) == 0 &&
		std::memcmp(&task.xnu_task.audit_token, &audit, sizeof(audit)) == 0 &&
		process._groups == groups && task.notifications == 2,
		"restoring discarded IDs or mixing a denied pair operand cannot mutate any current-process state");
	process._activeExecAttempt = 7;
	CHECK(process.credentials(dserver_credential_setreuid, UINT32_MAX, UINT32_MAX, result) == -EBUSY &&
		process.credentials(dserver_credential_setregid, 20, 20, result) == -EBUSY &&
		std::memcmp(&task.credentials, &before, sizeof(before)) == 0 && task.notifications == 2,
		"an active exec attempt excludes both pair setters before any credential mutation");
	CHECK(task.references == 1, "pair success, denial and exec exclusion release every selected task reference");
	observedProcess = nullptr;
	pthread_mutex_destroy(&task.xnu_task.lock);
}

static void testLegacyUidgid() {
	dtape_task_t task;
	newTask(task);
	auto process = std::make_shared<DarlingServer::Process>();
	process->_dtapeTask = &task;
	auto thread = std::make_shared<DarlingServer::Thread>();
	thread->owner = process;
	DarlingServer::Call::Uidgid call{thread};

	// Distinct real/effective/saved IDs expose collapsing a tuple even when the
	// requested effective ID is unchanged. Repeat for an already privileged caller.
	for (const dtape_credentials_t initial : {
		dtape_credentials_t{501, 502, 503, 20, 21, 22},
		dtape_credentials_t{501, 0, 0, 20, 0, 0},
	}) {
		task.credentials = initial;
		call._body = {-1, -1};
		call.processCall();
		CHECK(call.code == 0 && call.uid == static_cast<int32_t>(initial.effective_uid) &&
			call.gid == static_cast<int32_t>(initial.effective_gid),
			"a legacy query returns the effective pair from the current task");
		CHECK(std::memcmp(&task.credentials, &initial, sizeof(initial)) == 0 && task.references == 1,
			"a legacy query preserves all six IDs and releases its task reference");

		const security_token_t security = task.xnu_task.sec_token;
		const audit_token_t audit = task.xnu_task.audit_token;
		for (const auto request : {
			decltype(call._body){0, -1}, decltype(call._body){-1, 0},
			decltype(call._body){0, 0}, decltype(call._body){-2, INT32_MIN},
			decltype(call._body){static_cast<int32_t>(initial.effective_uid), static_cast<int32_t>(initial.effective_gid)},
		}) {
			task.credentials = initial;
			task.xnu_task.sec_token = security;
			task.xnu_task.audit_token = audit;
			task.notifications = 0;
			unsigned replies = call.replies;
			call._body = request;
			call.processCall();
			CHECK(call.replies == replies + 1 && call.code == -EOPNOTSUPP && call.uid == -1 && call.gid == -1,
				"every legacy mutation is rejected, including root and unchanged effective IDs");
			CHECK(std::memcmp(&task.credentials, &initial, sizeof(initial)) == 0 &&
				std::memcmp(&task.xnu_task.sec_token, &security, sizeof(security)) == 0 &&
				std::memcmp(&task.xnu_task.audit_token, &audit, sizeof(audit)) == 0 && task.notifications == 0,
				"a rejected legacy write preserves IDs, both tokens and notification state");
		}
	}

	task.credentials.effective_uid = UINT32_MAX - 1;
	task.credentials.effective_gid = UINT32_C(0x80000000);
	call._body = {-1, -1};
	call.processCall();
	CHECK(call.code == 0 && static_cast<uint32_t>(call.uid) == UINT32_MAX - 1 &&
		static_cast<uint32_t>(call.gid) == UINT32_C(0x80000000),
		"legacy query replies preserve high unsigned ID bit patterns");

	process->_dead = true;
	call.processCall();
	CHECK(call.code == -ESRCH && call.uid == -1 && call.gid == -1,
		"a legacy query uses the Process liveness check instead of a raw task pointer");
	thread->owner.reset();
	call.processCall();
	CHECK(call.code == -ESRCH, "a missing process is rejected");
	thread.reset();
	call.processCall();
	CHECK(call.code == -ESRCH, "an expired thread is rejected");
	CHECK(task.references == 1, "legacy requests leave no retained task reference");
	pthread_mutex_destroy(&task.xnu_task.lock);
}

static void testTaintQuery() {
	dtape_task_t task, child, clean;
	newTask(task);
	auto process = std::make_shared<DarlingServer::Process>();
	process->_dtapeTask = &task;
	auto thread = std::make_shared<DarlingServer::Thread>();
	thread->owner = process;
	DarlingServer::Call::CredentialTaint call;
	call._thread = thread;
	call.processCall();
	CHECK(call.replies == 1 && call.reply.header.code == 0 && call.reply.body.tainted == 0,
		"the actual RPC handler returns known clean state from the task");
	dtape_credentials_t values;
	bool tainted = true;
	CHECK(process->credentials(dserver_credential_setuid, 0, 0, values, &tainted) == 0 && !tainted,
		"an unchanged successful operation supplies the same clean snapshot");
	CHECK(process->credentials(dserver_credential_seteuid, 501, 0, values) == 0 &&
		process->credentials(dserver_credential_seteuid, 0, 0, values) == 0 && userIdsAre(task, 0),
		"real operations restore equal IDs after a temporary change");
	call.processCall();
	CHECK(call.reply.header.code == 0 && call.reply.body.tainted == 1,
		"restored equal IDs still return stored sticky taint");
	newTask(child, &task);
	process->_dtapeTask = &child;
	call.processCall();
	CHECK(call.reply.header.code == 0 && call.reply.body.tainted == 1,
		"the query reads taint inherited by the selected child task");
	dtape_task_credentials_on_exec(&child);
	call.processCall();
	CHECK(call.reply.header.code == 0 && call.reply.body.tainted == 1,
		"current conservative exec handling does not fabricate a clean reset");

	newTask(clean);
	clean.credentials = {501, 501, 501, 20, 20, 20};
	process->_dtapeTask = &clean;
	tainted = true;
	CHECK(process->credentials(dserver_credential_setuid, 0, 0, values, &tainted) == -EPERM && tainted &&
		!clean.credentials_tainted, "a denied operation leaves optional taint output and stored state untouched");
	CHECK(process->credentials(dserver_credential_get, 1, 0, values, &tainted) == -EINVAL && tainted &&
		process->credentials(dserver_credential_setreuid, 0, 0, values, &tainted) == -EPERM && tainted,
		"invalid operations and unauthorized pairs do not publish a taint output");
	call.processCall();
	CHECK(call.reply.header.code == 0 && call.reply.body.tainted == 0 && clean.notifications == 0,
		"repeated queries read the current task and never mutate its state");
	process->_dead = true;
	call.processCall();
	CHECK(call.reply.header.code == -ESRCH && call.reply.body.tainted == UINT32_MAX,
		"a dead process returns an error with an invalid value, never a clean result");
	thread->owner.reset();
	call.processCall();
	CHECK(call.reply.header.code == -ESRCH && call.reply.body.tainted == UINT32_MAX,
		"a missing process cannot manufacture taint state");
	thread.reset();
	call.processCall();
	CHECK(call.reply.header.code == -ESRCH && call.reply.body.tainted == UINT32_MAX,
		"an expired thread cannot manufacture taint state");
	CHECK(task.references == 1 && child.references == 1 && clean.references == 1,
		"query handlers release their selected task references");
	pthread_mutex_destroy(&task.xnu_task.lock);
	pthread_mutex_destroy(&child.xnu_task.lock);
	pthread_mutex_destroy(&clean.xnu_task.lock);
}

static void testGuestUid() {
	dtape_task_t task;
	newTask(task);
	DarlingServer::Process process{{}, &task};
	uint32_t uid = UINT32_MAX;
	CHECK(process.guestUID(uid) == 0 && uid == 0, "a successful root query returns UID zero explicitly");
	dtape_credentials_t values;
	CHECK(process.credentials(dserver_credential_seteuid, UINT32_MAX - 1, 0, values) == 0 &&
		process.guestUID(uid) == 0 && uid == UINT32_MAX - 1 && values.real_uid == 0,
		"the reader returns a high unsigned effective UID, not the real UID or an errno");
	uid = 12345;
	process._dead = true;
	CHECK(process.guestUID(uid) == -ESRCH && uid == 12345,
		"a dead process returns an error without supplying a valid-looking identity");
	process._dead = false;
	process._dtapeTask = nullptr;
	CHECK(process.guestUID(uid) == -ESRCH && uid == 12345,
		"a removed task leaves the UID output untouched");
	CHECK(task.references == 1, "UID reads release their selected task references");
	pthread_mutex_destroy(&task.xnu_task.lock);
}

static void testGroupsRpc() {
	dtape_task_t task;
	newTask(task);
	auto process = std::make_shared<DarlingServer::Process>();
	process->_dtapeTask = &task;
	process->_groups = {20, 30, 40};
	auto thread = std::make_shared<DarlingServer::Thread>();
	thread->owner = process;
	DarlingServer::Call::Groups call;
	call._thread = thread;
	call._body = {0, 0, 1, 0};
	call.processCall();
	CHECK(call.reply.header.code == 0 && call.reply.body.old_group_count == 3 && process->writes == 0,
		"a raw zero-capacity query reports count without accessing the supplied address");
	uint32_t output[4] = {99, 99, 99, 99};
	call._body = {0, 0, reinterpret_cast<uintptr_t>(output), 4};
	call.processCall();
	CHECK(call.reply.header.code == 0 && call.reply.body.old_group_count == 3 &&
		output[0] == 20 && output[2] == 40 && output[3] == 99,
		"a raw getter copies the whole list and leaves spare capacity untouched");
	unsigned reads = process->reads, writes = process->writes;
	call._body.old_group_space = 2;
	output[0] = 99;
	call.processCall();
	CHECK(call.reply.header.code == -EINVAL && process->writes == writes && output[0] == 99,
		"a small raw getter fails instead of truncating the list");
	call._body = {0, 0, 0, 4};
	call.processCall();
	CHECK(call.reply.header.code == -EFAULT, "a nonzero raw getter rejects a null output address");
	call._body = {0, 0, 1, UINT64_MAX};
	call.processCall();
	CHECK(call.reply.header.code == -EINVAL && process->writes == writes,
		"raw getter capacity cannot bypass the signed public count range");
	call._body = {0, 1, 0, 0};
	call.processCall();
	CHECK(call.reply.header.code == -EINVAL, "null setter pointer with nonzero count is invalid protocol");
	call._body = {1, DSERVER_GROUPS_MAX + 1, 0, 0};
	call.processCall();
	CHECK(call.reply.header.code == -EINVAL && process->reads == reads,
		"oversized raw setter is rejected before allocation or copy-in");
	uint32_t incoming[] = {7, 8};
	call._body = {reinterpret_cast<uintptr_t>(incoming), 2, reinterpret_cast<uintptr_t>(output), 4};
	call.processCall();
	CHECK(call.reply.header.code == -EINVAL && process->reads == reads && process->writes == writes,
		"combined get/set is rejected without side effects");
	call._body = {1, 0, 0, 0};
	call.processCall();
	CHECK(call.reply.header.code == 0 && process->groups().empty() && process->reads == reads,
		"non-null zero-count SET clears the list without reading its marker");
	call._body = {0, 0, reinterpret_cast<uintptr_t>(output), 4};
	call.processCall();
	CHECK(call.reply.header.code == 0 && call.reply.body.old_group_count == 0 &&
		process->writes == writes && output[0] == 99,
		"reading the cleared list reports zero without writing the output buffer");
	std::vector<uint32_t> maximum(DSERVER_GROUPS_MAX);
	for (unsigned i = 0; i < maximum.size(); ++i) maximum[i] = 100 + i;
	maximum.back() = UINT32_C(0x80000001);
	call._body = {reinterpret_cast<uintptr_t>(maximum.data()), maximum.size(), 0, 0};
	call.processCall();
	CHECK(call.reply.header.code == 0 && process->groups() == maximum,
		"the exact public maximum is accepted with unsigned group IDs intact");
	std::vector<uint32_t> maximumOutput(DSERVER_GROUPS_MAX + 1, 99);
	call._body = {0, 0, reinterpret_cast<uintptr_t>(maximumOutput.data()), INT_MAX};
	call.processCall();
	CHECK(call.reply.header.code == 0 && call.reply.body.old_group_count == maximum.size() &&
		std::equal(maximum.begin(), maximum.end(), maximumOutput.begin()) && maximumOutput.back() == 99,
		"a large valid capacity copies only the actual bounded group list");
	for (const auto request : {
		decltype(call._body){reinterpret_cast<uintptr_t>(incoming), 2, 1, 0},
		decltype(call._body){reinterpret_cast<uintptr_t>(incoming), 2, 0, 1},
	}) {
		reads = process->reads;
		writes = process->writes;
		call._body = request;
		call.processCall();
		CHECK(call.reply.header.code == -EINVAL && process->groups() == maximum &&
			process->reads == reads && process->writes == writes,
			"either old-list field makes a raw SET invalid before memory access");
	}
	call._body = {reinterpret_cast<uintptr_t>(incoming), 2, 0, 0};
	call.processCall();
	CHECK(call.reply.header.code == 0 && process->groups() == std::vector<uint32_t>({7, 8}),
		"a privileged raw setter commits the exact complete list");
	process->memoryError = EFAULT;
	call._body = {1, 2, 0, 0};
	call.processCall();
	CHECK(call.reply.header.code == -EFAULT && process->groups() == std::vector<uint32_t>({7, 8}),
		"failed copy-in cannot commit a partial group list");
	call._body = {0, 0, 1, 2};
	call.processCall();
	CHECK(call.reply.header.code == -EFAULT, "failed copy-out reaches the raw caller as EFAULT");
	process->memoryError = EPERM;
	call.processCall();
	CHECK(call.reply.header.code == -EPERM, "a native memory-transfer denial retains its error code");
	process->memoryError = 0;
	task.credentials.real_uid = 501;
	task.credentials.saved_uid = 502;
	CHECK(process->setGroups({7, 8}) == 0,
		"effective UID zero grants group mutation without requiring real or saved UID zero");
	task.credentials = {0, 501, 0, 0, 0, 0};
	CHECK(process->setGroups({0}) == -EPERM && process->groups() == std::vector<uint32_t>({7, 8}),
		"real or saved UID zero cannot authorize group mutation while effective UID is ordinary");
	task.credentials = {0, 0, 0, 0, 0, 0};
	dtape_credentials_t ids;
	CHECK(process->credentials(dserver_credential_setuid, 501, 0, ids) == 0,
		"fixture drops only the guest credential model through the real operation");
	incoming[0] = 0;
	call._body = {reinterpret_cast<uintptr_t>(incoming), 1, 0, 0};
	call.processCall();
	CHECK(call.reply.header.code == -EPERM && process->groups() == std::vector<uint32_t>({7, 8}),
		"bypassing the client and sending raw group zero cannot bypass server permission");
	call._body = {1, 0, 0, 0};
	call.processCall();
	CHECK(call.reply.header.code == -EPERM && process->groups() == std::vector<uint32_t>({7, 8}),
		"an unprivileged zero-count setter is still denied");
	CHECK(process->setGroups(std::vector<uint32_t>(DSERVER_GROUPS_MAX + 1)) == -EINVAL,
		"the internal Process setter independently retains the count bound");
	process->_dead = true;
	call.processCall();
	CHECK(call.reply.header.code == -ESRCH, "dead-process group mutation is rejected");
	thread->owner.reset();
	call.processCall();
	CHECK(call.reply.header.code == -ESRCH, "missing-process group request is rejected");
	thread.reset();
	call.processCall();
	CHECK(call.reply.header.code == -ESRCH && task.references == 1,
		"expired-thread group request is rejected without a task-reference leak");
	pthread_mutex_destroy(&task.xnu_task.lock);
}

enum class GroupRace { Drop, Replacement, RootReplacement, Death, MissingTask };

static void testGroupRetry(GroupRace race) {
	dtape_task_t original, replacement;
	newTask(original);
	newTask(replacement);
	dtape_credentials_t ids;
	if (race != GroupRace::RootReplacement &&
		dtape_task_credentials(&replacement, dserver_credential_setuid, 501, 0, &ids) != dtape_credential_success) abort();
	DarlingServer::Process process{{}, &original};
	process._groups = {7, 8};
	observedProcess = &process;
	{
		std::lock_guard lock(selectionMutex);
		selectedTask = nullptr;
	}
	task_lock(&original.xnu_task);
	int result = 1;
	std::thread setter([&] { result = process.setGroups({0}); });
	{
		std::unique_lock lock(selectionMutex);
		selectionChanged.wait(lock, [&] { return selectedTask == &original; });
	}
	{
		// A waiter must release its native Process lock before blocking on the
		// task lock, so exec, death and the concurrent drop can proceed here.
		std::unique_lock lock(process._rwlock);
		if (race == GroupRace::Replacement || race == GroupRace::RootReplacement || race == GroupRace::MissingTask) {
			process._dtapeTask = race == GroupRace::MissingTask ? nullptr : &replacement;
			dtape_task_release(&original);
		} else if (race == GroupRace::Death) {
			process._dead = true;
		} else {
			bool publish = false;
			if (dtape_task_credentials_locked(&original, dserver_credential_setuid,
				501, 0, &ids, &publish) != dtape_credential_success) abort();
		}
	}
	task_unlock(&original.xnu_task);
	setter.join();
	if (race == GroupRace::RootReplacement) {
		CHECK(result == 0 && process.groups() == std::vector<uint32_t>({0}),
			"a retried group mutation succeeds when the current replacement is privileged");
	} else {
		int expected = (race == GroupRace::Death || race == GroupRace::MissingTask) ? -ESRCH : -EPERM;
		CHECK(result == expected && process.groups() == std::vector<uint32_t>({7, 8}),
			"a retried group mutation uses the current live task's privilege and leaves denied state unchanged");
	}
	bool replaced = race == GroupRace::Replacement || race == GroupRace::RootReplacement || race == GroupRace::MissingTask;
	CHECK(original.references == (replaced ? 0U : 1U) && replacement.references == 1,
		"group retry releases every retained task reference");
	observedProcess = nullptr;
	pthread_mutex_destroy(&original.xnu_task.lock);
	pthread_mutex_destroy(&replacement.xnu_task.lock);
}

static void testConcurrentGroups() {
	dtape_task_t task;
	newTask(task);
	DarlingServer::Process process{{}, &task};
	const std::vector<uint32_t> first(DSERVER_GROUPS_MAX, 7), second(DSERVER_GROUPS_MAX, 8);
	process._groups = first;
	std::atomic<bool> start{false};
	bool writesSucceeded = true, readsCoherent = true;
	std::thread writer([&] {
		while (!start.load()) std::this_thread::yield();
		for (unsigned i = 0; i < 1000; ++i)
			writesSucceeded &= process.setGroups((i & 1) ? first : second) == 0;
	});
	std::thread reader([&] {
		start.store(true);
		for (unsigned i = 0; i < 1000; ++i) {
			auto snapshot = process.groups();
			readsCoherent &= snapshot == first || snapshot == second;
		}
	});
	writer.join();
	reader.join();
	CHECK(writesSucceeded && readsCoherent && task.references == 1,
		"concurrent replacements and queries observe complete lists without losing task references");
	pthread_mutex_destroy(&task.xnu_task.lock);
}

static void testGroupCommitBoundary() {
	dtape_task_t task;
	newTask(task);
	DarlingServer::Process process{{}, &task};
	struct Probe { DarlingServer::Process* process; bool called = false, committed = false; } probe{&process};
	task.xnu_task.after_unlock_context = &probe;
	task.xnu_task.after_unlock = [](void* context) {
		auto& probe = *static_cast<Probe*>(context);
		probe.called = true;
		probe.committed = probe.process->_groups == std::vector<uint32_t>({42});
	};
	CHECK(process.setGroups({42}) == 0 && probe.called && probe.committed,
		"the group list is already committed when the permission-protecting task lock is released");
	task.xnu_task.after_unlock = nullptr;
	pthread_mutex_destroy(&task.xnu_task.lock);
}

int main(int argc, char** argv) {
	// A regression holding the native Process lock while waiting must fail,
	// rather than hang the host test runner indefinitely.
	alarm(20);
	if (argc == 2 && std::strcmp(argv[1], "legacy") == 0) {
		testLegacyUidgid();
	} else if (argc == 2 && std::strcmp(argv[1], "taint") == 0) {
		testTaintQuery();
		testRetry(Race::Replacement, Operation::QueryTaint);
		testRetry(Race::Death, Operation::QueryTaint);
		testRetry(Race::MissingTask, Operation::QueryTaint);
	} else if (argc == 2 && std::strcmp(argv[1], "uid") == 0) {
		testGuestUid();
		testRetry(Race::Replacement, Operation::QueryUid);
		testRetry(Race::Death, Operation::QueryUid);
		testRetry(Race::MissingTask, Operation::QueryUid);
	} else if (argc == 2 && std::strcmp(argv[1], "groups") == 0) {
		testGroupsRpc();
		testGroupRetry(GroupRace::Drop);
		testGroupRetry(GroupRace::Replacement);
		testGroupRetry(GroupRace::RootReplacement);
		testGroupRetry(GroupRace::Death);
		testGroupRetry(GroupRace::MissingTask);
		testGroupCommitBoundary();
		testConcurrentGroups();
	} else {
		testRetry(Race::Replacement);
		testRetry(Race::Death);
		testRetry(Race::MissingTask);
		testCompletedBeforeExec();
		testRetry(Race::Replacement, Operation::SetUidPair);
		testRetry(Race::Death, Operation::SetUidPair);
		testRetry(Race::MissingTask, Operation::SetUidPair);
		testCredentialPairs();
	}
	CHECK(notificationsUnlocked, "token notification runs after releasing task and Process locks");
	CHECK(finalReleaseUnlocked, "final task release runs after releasing the Process lock");
	if (argc == 2 && std::strcmp(argv[1], "groups") == 0)
		std::printf("GROUPS_SERVER_RESULT checks=%u failures=%d\n", checks, failures);
	std::printf("%s (%d failures)\n", failures ? "FAILED" : "OK", failures);
	return failures != 0;
}
