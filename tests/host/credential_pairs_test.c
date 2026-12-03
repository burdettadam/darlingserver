// Production task-credentials.c, with the existing pthread-backed task fixture.
// Observed vectors and the approved inference are described in credential-pairs.md.
// These tests never change the host process's IDs or filesystem permissions.
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/rpc-supplement.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define KEEP UINT32_MAX
#define A UINT32_C(61001)
#define B UINT32_C(61002)

const security_token_t KERNEL_SECURITY_TOKEN = {{0, 1}};
const audit_token_t KERNEL_AUDIT_TOKEN = {{0}};
static unsigned checks, failures;

#define CHECK(condition, description) do { \
	++checks; \
	if (!(condition)) { ++failures; printf("FAIL %s\n", description); } \
} while (0)

void dtape_sq_task_tokens_changed(dtape_task_t* task) {
	// The production notification also takes this lock. Error-checking mutexes
	// expose notification while the credential writer still owns the lock.
	task_lock(&task->xnu_task);
	++task->notifications;
	task_unlock(&task->xnu_task);
}

static void new_task(dtape_task_t* task, dtape_task_t* parent) {
	memset(task, 0, sizeof(*task));
	task->saved_pid = 123;
	pthread_mutexattr_t attr;
	if (pthread_mutexattr_init(&attr) != 0 ||
		pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK) != 0 ||
		pthread_mutex_init(&task->xnu_task.lock, &attr) != 0) abort();
	pthread_mutexattr_destroy(&attr);
	dtape_task_initialize_credentials(task, parent);
}

static int same_ids(const dtape_credentials_t* left, const dtape_credentials_t* right) {
	return left->real_uid == right->real_uid && left->effective_uid == right->effective_uid &&
		left->saved_uid == right->saved_uid && left->real_gid == right->real_gid &&
		left->effective_gid == right->effective_gid && left->saved_gid == right->saved_gid;
}

static void seed_task(dtape_task_t* task, dtape_credentials_t ids) {
	new_task(task, NULL);
	task->credentials = ids;
	task->xnu_task.sec_token = (security_token_t){{ids.effective_uid, ids.effective_gid}};
	task->xnu_task.audit_token = (audit_token_t){{91, ids.effective_uid, ids.effective_gid,
		ids.real_uid, ids.real_gid, 123, 92, 93}};
}

static int tokens_match(const dtape_task_t* task, const dtape_credentials_t* ids) {
	const security_token_t security = {{ids->effective_uid, ids->effective_gid}};
	const audit_token_t audit = {{91, ids->effective_uid, ids->effective_gid,
		ids->real_uid, ids->real_gid, 123, 92, 93}};
	return memcmp(&security, &task->xnu_task.sec_token, sizeof(security)) == 0 &&
		memcmp(&audit, &task->xnu_task.audit_token, sizeof(audit)) == 0;
}

static void verify_transition(dtape_task_t* task, uint32_t operation, uint32_t first, uint32_t second,
	dtape_credential_status_t expected_status, dtape_credentials_t expected, const char* description) {
	const dtape_credentials_t before = task->credentials;
	const bool was_tainted = task->credentials_tainted;
	const unsigned notifications = task->notifications;
	dtape_credentials_t result;
	CHECK(dtape_task_credentials(task, operation, first, second, &result) == expected_status &&
		same_ids(&result, &expected) && same_ids(&task->credentials, &expected), description);
	CHECK(tokens_match(task, &expected), "pair aligns all token identity fields and preserves unrelated audit words");
	CHECK(task->credentials_tainted == (was_tainted || !same_ids(&before, &expected)),
		"pair taint tracks all six IDs, including a saved-only change");
	bool token_change = before.real_uid != expected.real_uid || before.effective_uid != expected.effective_uid ||
		before.real_gid != expected.real_gid || before.effective_gid != expected.effective_gid;
	CHECK(task->notifications == notifications + token_change,
		"pair publishes once for changed token IDs and never for saved-only or rejected changes");
}

static void test_observed_pairs(bool group) {
	const uint32_t real = group ? 20 : 501;
	// Exact recorded public-API outcomes, not expectations calculated by a model
	// of the implementation. Bit positions in restore_mask are 0, real, A, B.
	const struct {
		const char* name;
		bool unprivileged;
		uint32_t first, second;
		dtape_credential_status_t status;
		uint32_t real_after, effective_after, saved_after, restore_mask;
	} cases[] = {
		{"root-no-op", false, KEEP, KEEP, dtape_credential_success, real, 0, 0, 3},
		{"root-effective-to-real", false, KEEP, real, dtape_credential_success, real, real, real, 2},
		{"root-explicit-current-real", false, real, KEEP, dtape_credential_success, real, 0, 0, 3},
		{"root-real-only", false, A, KEEP, dtape_credential_success, A, 0, 0, 5},
		{"root-effective-only", false, KEEP, A, dtape_credential_success, real, A, A, 6},
		{"root-both-different", false, A, B, dtape_credential_success, A, B, B, 12},
		{"root-both-same", false, A, A, dtape_credential_success, A, A, A, 4},
		{"unprivileged-no-op", true, KEEP, KEEP, dtape_credential_success, real, A, A, 6},
		{"unprivileged-swap", true, A, real, dtape_credential_success, A, real, real, 6},
		{"unprivileged-real-to-effective", true, A, KEEP, dtape_credential_success, A, A, A, 4},
		{"unprivileged-effective-to-real", true, KEEP, real, dtape_credential_success, real, real, real, 2},
		{"unprivileged-unrelated-real", true, B, KEEP, dtape_credential_denied, real, A, 0, 3},
		{"unprivileged-unrelated-effective", true, KEEP, B, dtape_credential_denied, real, A, 0, 3},
		{"unprivileged-partial-rejection", true, A, B, dtape_credential_denied, real, A, 0, 3},
		{"unprivileged-saved-only-effective", true, KEEP, 0, dtape_credential_success, real, 0, 0, 3},
	};
	for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
		dtape_credentials_t initial = {501, 0, 0, 20, 0, 0};
		if (cases[index].unprivileged) {
			initial.effective_uid = group ? 501 : A;
			if (group) initial.effective_gid = A;
		}
		dtape_task_t task;
		seed_task(&task, initial);
		dtape_credentials_t expected = initial;
		if (group) {
			expected.real_gid = cases[index].real_after;
			expected.effective_gid = cases[index].effective_after;
			expected.saved_gid = cases[index].saved_after;
		} else {
			expected.real_uid = cases[index].real_after;
			expected.effective_uid = cases[index].effective_after;
			expected.saved_uid = cases[index].saved_after;
		}
		printf("CASE domain=%s name=%s\n", group ? "gid" : "uid", cases[index].name);
		verify_transition(&task, group ? dserver_credential_setregid : dserver_credential_setreuid,
			cases[index].first, cases[index].second, cases[index].status, expected, cases[index].name);

		const uint32_t targets[] = {0, real, A, B};
		for (unsigned candidate = 0; candidate < 4; ++candidate) {
			dtape_task_t challenge;
			new_task(&challenge, &task);
			dtape_credentials_t result;
			if (group) {
				CHECK(dtape_task_credentials(&challenge, dserver_credential_seteuid, 501, 0, &result) ==
					dtape_credential_success, "group restoration challenge drops effective UID first");
			}
			CHECK(dtape_task_credentials(&challenge, group ? dserver_credential_setegid : dserver_credential_seteuid,
				cases[index].real_after, 0, &result) == dtape_credential_success && result.effective_uid != 0,
				"each saved-ID challenge independently normalizes to a nonprivileged real ID");
			const dtape_credentials_t before = challenge.credentials;
			const security_token_t security = challenge.xnu_task.sec_token;
			const audit_token_t audit = challenge.xnu_task.audit_token;
			const unsigned notifications = challenge.notifications;
			const bool tainted = challenge.credentials_tainted;
			dtape_credential_status_t status = dtape_task_credentials(&challenge,
				group ? dserver_credential_setegid : dserver_credential_seteuid, targets[candidate], 0, &result);
			bool accepted = (cases[index].restore_mask & (1U << candidate)) != 0;
			CHECK(status == (accepted ? dtape_credential_success : dtape_credential_denied),
				"independent restoration challenge matches the recorded native acceptance matrix");
			CHECK(accepted ? (group ? result.effective_gid : result.effective_uid) == targets[candidate] :
				(same_ids(&result, &before) && same_ids(&challenge.credentials, &before) &&
				memcmp(&security, &challenge.xnu_task.sec_token, sizeof(security)) == 0 &&
				memcmp(&audit, &challenge.xnu_task.audit_token, sizeof(audit)) == 0 &&
				challenge.notifications == notifications && challenge.credentials_tainted == tainted),
				"restoration changes only an accepted effective ID; refusal preserves every observed field");
			pthread_mutex_destroy(&challenge.xnu_task.lock);
		}
		CHECK(same_ids(&task.credentials, &expected), "restoration challenges cannot modify their parent task");
		pthread_mutex_destroy(&task.xnu_task.lock);
	}
}

static void test_general_pair_rules(void) {
	const dtape_credentials_t ordinary = {501, 502, 503, 20, 21, 22};
	const dtape_credentials_t root = {501, 0, 503, 20, 21, 22};
	const struct {
		const char* name;
		dtape_credentials_t before;
		uint32_t operation, first, second;
		dtape_credential_status_t status;
		dtape_credentials_t after;
	} cases[] = {
		{"nonzero saved UID authorizes an effective-only pair operand", ordinary, dserver_credential_setreuid,
			KEEP, 503, dtape_credential_success, {501, 503, 503, 20, 21, 22}},
		{"nonzero saved GID authorizes an effective-only pair operand", ordinary, dserver_credential_setregid,
			KEEP, 22, dtape_credential_success, {501, 502, 503, 20, 22, 22}},
		{"saved-only real UID remains conservatively denied", ordinary, dserver_credential_setreuid,
			503, KEEP, dtape_credential_denied, ordinary},
		{"saved-only real GID remains conservatively denied", ordinary, dserver_credential_setregid,
			22, KEEP, dtape_credential_denied, ordinary},
		{"a rejected real UID prevents an otherwise permitted effective change", ordinary, dserver_credential_setreuid,
			503, 501, dtape_credential_denied, ordinary},
		{"a rejected real GID prevents an otherwise permitted effective change", ordinary, dserver_credential_setregid,
			22, 20, dtape_credential_denied, ordinary},
		{"UID swap authorizes both operands from the pre-call tuple", ordinary, dserver_credential_setreuid,
			502, 501, dtape_credential_success, {502, 501, 501, 20, 21, 22}},
		{"GID swap authorizes both operands from the pre-call tuple", ordinary, dserver_credential_setregid,
			21, 20, dtape_credential_success, {501, 502, 503, 21, 20, 20}},
		{"explicit current UID pair still commits saved to effective", ordinary, dserver_credential_setreuid,
			501, 502, dtape_credential_success, {501, 502, 502, 20, 21, 22}},
		{"explicit current GID pair still commits saved to effective", ordinary, dserver_credential_setregid,
			20, 21, dtape_credential_success, {501, 502, 503, 20, 21, 21}},
		{"root pair preserves high unsigned UID bit patterns", root, dserver_credential_setreuid,
			UINT32_MAX - 1, UINT32_C(0x80000000), dtape_credential_success,
			{UINT32_MAX - 1, UINT32_C(0x80000000), UINT32_C(0x80000000), 20, 21, 22}},
		{"root pair preserves high unsigned GID bit patterns", root, dserver_credential_setregid,
			UINT32_C(0x80000000), UINT32_MAX - 1, dtape_credential_success,
			{501, 0, 503, UINT32_C(0x80000000), UINT32_MAX - 1, UINT32_MAX - 1}},
		{"group zero never grants privilege to change unrelated group IDs", {501, 502, 0, 20, 0, 0},
			dserver_credential_setregid, A, B, dtape_credential_denied, {501, 502, 0, 20, 0, 0}},
		{"saved UID zero never grants privilege to change unrelated user IDs", {501, 502, 0, 20, 21, 22},
			dserver_credential_setreuid, A, B, dtape_credential_denied, {501, 502, 0, 20, 21, 22}},
		{"unknown operations remain invalid even with pair-shaped operands", root, 7,
			KEEP, KEEP, dtape_credential_invalid, root},
	};
	for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
		dtape_task_t task;
		seed_task(&task, cases[index].before);
		verify_transition(&task, cases[index].operation, cases[index].first, cases[index].second,
			cases[index].status, cases[index].after, cases[index].name);
		pthread_mutex_destroy(&task.xnu_task.lock);
	}
	for (unsigned group = 0; group < 2; ++group) {
		dtape_task_t task, child;
		seed_task(&task, ordinary);
		dtape_credentials_t expected = ordinary;
		if (group) expected.saved_gid = 21; else expected.saved_uid = 502;
		for (unsigned repeat = 0; repeat < 2; ++repeat) {
			verify_transition(&task, group ? dserver_credential_setregid : dserver_credential_setreuid,
				KEEP, KEEP, dtape_credential_success, expected,
				"QUIRK: repeated unchanged pair saves effective ID without extra token publication");
		}
		new_task(&child, &task);
		CHECK(same_ids(&child.credentials, &expected) && child.credentials_tainted && tokens_match(&child, &expected),
			"fork initialization inherits the saved-only transition, coherent tokens and taint");
		pthread_mutex_destroy(&child.xnu_task.lock);
		pthread_mutex_destroy(&task.xnu_task.lock);
	}
}

struct concurrent_pair {
	dtape_task_t* task;
	bool group;
	bool valid;
};

static void* swap_pairs(void* context) {
	struct concurrent_pair* race = context;
	for (unsigned index = 0; index < 10000; ++index) {
		dtape_credentials_t result;
		if (dtape_task_credentials(race->task, race->group ? dserver_credential_setregid : dserver_credential_setreuid,
			index & 1 ? A : B, index & 1 ? B : A, &result) != dtape_credential_success) race->valid = false;
	}
	return NULL;
}

static void test_concurrent_pairs(bool group) {
	dtape_task_t task, child;
	seed_task(&task, group ? (dtape_credentials_t){501, 501, 501, A, B, B} :
		(dtape_credentials_t){A, B, B, 20, 20, 20});
	new_task(&child, NULL);
	struct concurrent_pair race = {&task, group, true};
	pthread_t writer;
	if (pthread_create(&writer, NULL, swap_pairs, &race) != 0) abort();
	bool coherent = true;
	for (unsigned index = 0; index < 10000; ++index) {
		dtape_task_initialize_credentials(&child, &task);
		const dtape_credentials_t* ids = &child.credentials;
		const uint32_t real = group ? ids->real_gid : ids->real_uid;
		const uint32_t effective = group ? ids->effective_gid : ids->effective_uid;
		const uint32_t saved = group ? ids->saved_gid : ids->saved_uid;
		if (!(((real == A && effective == B) || (real == B && effective == A)) && saved == effective &&
			tokens_match(&child, ids))) coherent = false;
	}
	if (pthread_join(writer, NULL) != 0) abort();
	CHECK(race.valid && coherent, "concurrent unprivileged swaps and fork snapshots never expose a partial pair or stale token");
	pthread_mutex_destroy(&child.xnu_task.lock);
	pthread_mutex_destroy(&task.xnu_task.lock);
}

int main(void) {
	alarm(20);
	test_observed_pairs(false);
	test_observed_pairs(true);
	test_general_pair_rules();
	test_concurrent_pairs(false);
	test_concurrent_pairs(true);
	printf("CREDENTIAL_PAIRS_RESULT checks=%u failures=%u\n", checks, failures);
	return failures != 0;
}
