// Tests the real task-credentials.c with a pthread task lock. Public contracts and
// the activation boundary are recorded in tests/task-credentials.md.
#include "guest-credential-fixture.h"
#include <darlingserver/rpc-supplement.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

const security_token_t KERNEL_SECURITY_TOKEN = {{0, 1}};
const audit_token_t KERNEL_AUDIT_TOKEN = {{0}};

static int failures;
#define CHECK(condition, message) do { \
	int passed = !!(condition); \
	printf("%s %s\n", passed ? "PASS" : "FAIL", message); \
	if (!passed) ++failures; \
} while (0)

void dtape_sq_task_tokens_changed(dtape_task_t* task) {
	// The production notification acquires the task lock too. An error-checking
	// mutex detects a call made while the credential writer still holds it.
	task_lock(&task->xnu_task);
	++task->notifications;
	task_unlock(&task->xnu_task);
}

static void prepare_task(dtape_task_t* task, uint32_t pid) {
	memset(task, 0, sizeof(*task));
	task->saved_pid = pid;
	pthread_mutexattr_t attributes;
	if (pthread_mutexattr_init(&attributes) != 0 ||
		pthread_mutexattr_settype(&attributes, PTHREAD_MUTEX_ERRORCHECK) != 0 ||
		pthread_mutex_init(&task->xnu_task.lock, &attributes) != 0) abort();
	pthread_mutexattr_destroy(&attributes);
}

static void new_task(dtape_task_t* task, uint32_t pid, dtape_task_t* parent) {
	prepare_task(task, pid);
	dtape_task_initialize_credentials(task, parent);
}

static int equal_credentials(const dtape_credentials_t* left, const dtape_credentials_t* right) {
	return left->real_uid == right->real_uid && left->effective_uid == right->effective_uid &&
		left->saved_uid == right->saved_uid && left->real_gid == right->real_gid &&
		left->effective_gid == right->effective_gid && left->saved_gid == right->saved_gid;
}

// Keep the test oracle independent of the production equality helper.
static void test_numeric_credential_equality(void) {
	const dtape_credentials_t before = {0, 1, UINT32_MAX - 1, 20, 21, 22};
	dtape_credentials_t copy = before;
	CHECK(dtape_credentials_equal(&before, &copy), "equal values compare equal");
	uint32_t* fields[] = {&copy.real_uid, &copy.effective_uid, &copy.saved_uid,
		&copy.real_gid, &copy.effective_gid, &copy.saved_gid};
	const char* names[] = {"real UID", "effective UID", "saved UID",
		"real GID", "effective GID", "saved GID"};
	for (size_t index = 0; index < sizeof(fields) / sizeof(fields[0]); ++index) {
		*fields[index] ^= UINT32_MAX;
		char label[128];
		snprintf(label, sizeof(label), "changing only %s compares unequal in both directions", names[index]);
		CHECK(!equal_credentials(&before, &copy) &&
			!dtape_credentials_equal(&before, &copy) && !dtape_credentials_equal(&copy, &before), label);
		*fields[index] ^= UINT32_MAX;
	}
	CHECK(dtape_credentials_equal(&before, &copy), "restored values compare equal");
}

static void test_exec_baseline_equality(void) {
	const dtape_credentials_t before = {101, 102, 103, 104, 105, 106};
	for (int tainted = 0; tainted < 2; ++tainted) {
		dtape_exec_credential_plan_t plan = {.before = before, .before_tainted = tainted != 0};
		dtape_credentials_t current = before;
		CHECK(dtape_exec_baseline_matches(&plan, &current, tainted != 0),
			"exact baseline matches");
		CHECK(!dtape_exec_baseline_matches(&plan, &current, tainted == 0),
			"changed history rejects otherwise identical IDs");
		uint32_t* fields[] = {&current.real_uid, &current.effective_uid, &current.saved_uid,
			&current.real_gid, &current.effective_gid, &current.saved_gid};
		for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
			++*fields[i];
			CHECK(!dtape_exec_baseline_matches(&plan, &current, tainted != 0),
				"each numeric baseline member is independently required");
			--*fields[i];
		}
		CHECK(equal_credentials(&before, &current) && equal_credentials(&before, &plan.before),
			"baseline comparison does not mutate either tuple");
	}
}

static int credential_tokens_match(const dtape_task_t* task) {
	const dtape_credentials_t* c = &task->credentials;
	return task->xnu_task.sec_token.val[0] == c->effective_uid &&
		task->xnu_task.sec_token.val[1] == c->effective_gid &&
		task->xnu_task.audit_token.val[1] == c->effective_uid &&
		task->xnu_task.audit_token.val[2] == c->effective_gid &&
		task->xnu_task.audit_token.val[3] == c->real_uid &&
		task->xnu_task.audit_token.val[4] == c->real_gid &&
		task->xnu_task.audit_token.val[5] == task->saved_pid;
}

static void test_initial_and_typed_state(void) {
	dtape_task_t task, kernel, zero_pid_guest;
	dtape_credentials_t snapshot;
	prepare_task(&kernel, 0);
	kernel.credentials_tainted = true;
	dtape_task_initialize_kernel_credentials(&kernel);
	CHECK(memcmp(&kernel.xnu_task.sec_token, &KERNEL_SECURITY_TOKEN, sizeof(KERNEL_SECURITY_TOKEN)) == 0,
		"the kernel task retains its distinguished sender token");
	const dtape_credentials_t root = {0};
	CHECK(equal_credentials(&kernel.credentials, &root) && !kernel.credentials_tainted &&
		memcmp(&kernel.xnu_task.audit_token, &KERNEL_AUDIT_TOKEN, sizeof(KERNEL_AUDIT_TOKEN)) == 0 && kernel.notifications == 0,
		"explicit kernel initialization retains the kernel audit identity and initializes clean root state");
	new_task(&zero_pid_guest, 0, NULL);
	CHECK(equal_credentials(&zero_pid_guest.credentials, &root) && credential_tokens_match(&zero_pid_guest) &&
		!zero_pid_guest.credentials_tainted && zero_pid_guest.notifications == 0,
		"a parentless guest with PID zero still receives coherent guest tokens, not the kernel token");
	new_task(&task, 42, &kernel);
	dtape_task_get_credentials(&task, &snapshot);
	CHECK(equal_credentials(&snapshot, &root), "the initial guest task starts with six root IDs");
	CHECK(credential_tokens_match(&task) && !task.credentials_tainted && task.notifications == 0,
		"a guest inheriting from the kernel derives both tokens from its guest IDs and records its PID");
	task.xnu_task.audit_token.val[0] = 91;
	task.xnu_task.audit_token.val[6] = 92;
	task.xnu_task.audit_token.val[7] = 93;

	CHECK(snapshot.effective_uid == 0 && snapshot.effective_gid == 0, "initial effective IDs precede the drop");
	fixture_drop_ids(&task, 501, 20);
	dtape_task_get_credentials(&task, &snapshot);
	const dtape_credentials_t dropped = {501, 501, 501, 20, 20, 20};
	CHECK(equal_credentials(&snapshot, &dropped), "typed setters update all six IDs");
	CHECK(credential_tokens_match(&task), "typed updates align security and audit effective and real IDs");
	CHECK(task.xnu_task.audit_token.val[0] == 91 && task.xnu_task.audit_token.val[6] == 92 &&
		task.xnu_task.audit_token.val[7] == 93,
		"token alignment preserves unrelated audit identity and session fields");
	CHECK(task.notifications == 2, "each changed token is published once");
	CHECK(dtape_task_credentials(&task, dserver_credential_get, 0, 0, &snapshot) == dtape_credential_success &&
		equal_credentials(&snapshot, &dropped), "typed query returns the current IDs");
	CHECK(task.notifications == 2, "a read-only query does not publish a token change");

	dtape_task_t high;
	new_task(&high, 43, NULL);
	fixture_drop_ids(&high, UINT32_MAX - 1, 20);
	CHECK(dtape_task_credentials(&high, dserver_credential_setreuid, UINT32_MAX, UINT32_MAX,
		&snapshot) == dtape_credential_success, "unchanged pair preserves nobody");
	const dtape_credentials_t nobody = {UINT32_MAX - 1, UINT32_MAX - 1, UINT32_MAX - 1, 20, 20, 20};
	CHECK(equal_credentials(&snapshot, &nobody), "only minus one is a sentinel; nobody retains its unsigned ID");
	CHECK(credential_tokens_match(&high), "high unsigned IDs remain coherent in every credential-token field");

	dtape_task_initialize_credentials(&high, NULL);
	fixture_drop_ids(&high, UINT32_MAX - 1, UINT32_MAX - 1);
	CHECK(dtape_task_credentials(&high, dserver_credential_setregid, UINT32_MAX, UINT32_MAX,
		&snapshot) == dtape_credential_success, "unchanged group pair preserves nobody");
	CHECK(snapshot.real_gid == UINT32_MAX - 1 && snapshot.effective_gid == UINT32_MAX - 1 &&
		snapshot.saved_gid == UINT32_MAX - 1 && snapshot.real_uid == UINT32_MAX - 1,
		"the same sentinel and unsigned-ID rules apply to groups");
	CHECK(credential_tokens_match(&high), "high unsigned group IDs remain coherent in both tokens");
	dtape_task_initialize_credentials(&high, NULL);
	fixture_drop_ids(&high, 0x80000000u, 0xfffffff0u);
	dtape_task_get_credentials(&high, &snapshot);
	const dtape_credentials_t highBits = {0x80000000u, 0x80000000u, 0x80000000u,
		0xfffffff0u, 0xfffffff0u, 0xfffffff0u};
	CHECK(equal_credentials(&snapshot, &highBits) && credential_tokens_match(&high),
		"IDs above INT32_MAX survive typed changes and reads without sign extension");
	pthread_mutex_destroy(&high.xnu_task.lock);
	CHECK(equal_credentials(&kernel.credentials, &root) && !kernel.credentials_tainted &&
		memcmp(&kernel.xnu_task.sec_token, &KERNEL_SECURITY_TOKEN, sizeof(KERNEL_SECURITY_TOKEN)) == 0 &&
		memcmp(&kernel.xnu_task.audit_token, &KERNEL_AUDIT_TOKEN, sizeof(KERNEL_AUDIT_TOKEN)) == 0 && kernel.notifications == 0,
		"guest initialization and updates do not alter the kernel task's distinguished identity");
	pthread_mutex_destroy(&task.xnu_task.lock);
	pthread_mutex_destroy(&kernel.xnu_task.lock);
	pthread_mutex_destroy(&zero_pid_guest.xnu_task.lock);
}

static void test_task_copy_and_exec_state(void) {
	dtape_task_t parent, child;
	new_task(&parent, 50, NULL);
	// Distinct IDs are an independent fixture; no privileged guest execution is claimed.
	parent.credentials = (dtape_credentials_t){501, 0, 0, 20, 80, 80};
	parent.credentials_tainted = true;
	parent.xnu_task.sec_token = (security_token_t){{0, 80}};
	parent.xnu_task.audit_token = (audit_token_t){{501, 0, 80, 501, 20, 50, 77, 88}};
	new_task(&child, 51, &parent);
	CHECK(equal_credentials(&child.credentials, &parent.credentials), "a child task snapshot preserves all six IDs");
	CHECK(credential_tokens_match(&child) && child.credentials_tainted,
		"a child task snapshot retains coherent tokens, taint and the child's PID");
	CHECK(memcmp(&child.xnu_task.sec_token, &parent.xnu_task.sec_token, sizeof(security_token_t)) == 0 &&
		child.xnu_task.audit_token.val[3] == 501 && child.xnu_task.audit_token.val[4] == 20,
		"a child task snapshot preserves the parent's other credential-token fields");
	CHECK(child.xnu_task.audit_token.val[0] == 501 && child.xnu_task.audit_token.val[6] == 77 &&
		child.xnu_task.audit_token.val[7] == 88, "a child task snapshot preserves unrelated audit-token fields");

	child.credentials.effective_uid = 502;
	child.credentials.effective_gid = 21;
	child.xnu_task.sec_token = (security_token_t){{502, 21}};
	child.xnu_task.audit_token.val[1] = 502;
	child.xnu_task.audit_token.val[2] = 21;
	dtape_task_credentials_on_exec(&child);
	const dtape_credentials_t executed = {501, 502, 502, 20, 21, 21};
	CHECK(equal_credentials(&child.credentials, &executed), "successful exec saves effective IDs and preserves real IDs");
	CHECK(credential_tokens_match(&child) && child.credentials_tainted,
		"saving effective IDs on exec preserves coherent tokens and known taint");
	CHECK(parent.credentials.saved_uid == 0 && parent.credentials.saved_gid == 80,
		"child exec does not alter the parent's saved IDs");
	CHECK(child.notifications == 0, "saving IDs alone does not publish unchanged Mach tokens");
	pthread_mutex_destroy(&child.xnu_task.lock);

	// A historical or damaged parent token is not authoritative for a new guest.
	// Keep the parent adversarial: initialization must normalize only the child.
	parent.credentials = (dtape_credentials_t){501, 501, 501, 20, 20, 20};
	parent.xnu_task.sec_token = KERNEL_SECURITY_TOKEN;
	parent.xnu_task.audit_token.val[1] = parent.xnu_task.audit_token.val[2] = 0;
	parent.xnu_task.audit_token.val[3] = parent.xnu_task.audit_token.val[4] = 0;
	const security_token_t stale_security = parent.xnu_task.sec_token;
	const audit_token_t stale_audit = parent.xnu_task.audit_token;
	new_task(&child, 52, &parent);
	CHECK(equal_credentials(&child.credentials, &parent.credentials) && credential_tokens_match(&child) &&
		child.credentials_tainted && child.xnu_task.audit_token.val[0] == 501 &&
		child.xnu_task.audit_token.val[6] == 77 && child.xnu_task.audit_token.val[7] == 88 && child.notifications == 0,
		"guest inheritance derives identity fields from the locked credentials while preserving unrelated audit state");
	CHECK(memcmp(&parent.xnu_task.sec_token, &stale_security, sizeof(stale_security)) == 0 &&
		memcmp(&parent.xnu_task.audit_token, &stale_audit, sizeof(stale_audit)) == 0 && parent.notifications == 0,
		"copying an adversarial parent snapshot does not repair or publish the parent's state");
	pthread_mutex_destroy(&child.xnu_task.lock);
	pthread_mutex_destroy(&parent.xnu_task.lock);
}

static void* change_credentials(void* context) {
	dtape_task_t* task = context;
	for (int index = 0; index < 20000; ++index) {
		if (index & 1) fixture_next_generation(task, 600, 700);
		else fixture_next_generation(task, 400, 500);
	}
	return NULL;
}

static int coherent_pair(const dtape_credentials_t* c) {
	return c->real_uid == c->effective_uid && c->saved_uid == c->effective_uid &&
		c->real_gid == c->effective_gid && c->saved_gid == c->effective_gid &&
		((c->real_uid == 400 && c->real_gid == 500) || (c->real_uid == 600 && c->real_gid == 700));
}

static void test_concurrent_snapshot(void) {
	dtape_task_t parent, child;
	new_task(&parent, 60, NULL);
	new_task(&child, 61, NULL);
	fixture_drop_ids(&parent, 400, 500);
	pthread_t writer;
	if (pthread_create(&writer, NULL, change_credentials, &parent) != 0) abort();
	int snapshots_ok = 1, child_copies_ok = 1;
	for (int index = 0; index < 20000; ++index) {
		dtape_credentials_t snapshot;
		dtape_task_get_credentials(&parent, &snapshot);
		if (!coherent_pair(&snapshot)) snapshots_ok = 0;
		dtape_task_initialize_credentials(&child, &parent);
		if (!coherent_pair(&child.credentials) || !credential_tokens_match(&child) || !child.credentials_tainted) child_copies_ok = 0;
	}
	if (pthread_join(writer, NULL) != 0) abort();
	CHECK(snapshots_ok, "concurrent readers never see a partially updated UID/GID tuple");
	CHECK(child_copies_ok, "task initialization copies credentials, tokens and taint as one coherent snapshot");
	pthread_mutex_destroy(&child.xnu_task.lock);
	pthread_mutex_destroy(&parent.xnu_task.lock);
}

static void test_typed_operations(void) {
	// These independent fixture states represent ordinary, temporarily dropped,
	// and set-ID execution states. No fixture uses host credential syscalls.
	const dtape_credentials_t elevated = {501, 0, 0, 20, 80, 80};
	const dtape_credentials_t dropped = {501, 501, 0, 20, 20, 80};
	const dtape_credentials_t ordinary = {501, 501, 501, 20, 20, 20};
	struct transition {
		const char* description;
		dtape_credentials_t before;
		uint32_t operation, first, second;
		dtape_credential_status_t status;
		dtape_credentials_t after;
	} cases[] = {
		{"GET returns all six distinct IDs", elevated, dserver_credential_get, 0, 0,
			dtape_credential_success, elevated},
		{"GET rejects a nonzero first operand", elevated, dserver_credential_get, 1, 0,
			dtape_credential_invalid, elevated},
		{"GET rejects a nonzero second operand", elevated, dserver_credential_get, 0, 1,
			dtape_credential_invalid, elevated},
		{"unknown operations leave all state unchanged", elevated, UINT32_MAX, 0, 0,
			dtape_credential_invalid, elevated},
		{"setuid commits all three user IDs for guest root", elevated, dserver_credential_setuid, 502, 0,
			dtape_credential_success, {502, 502, 502, 20, 80, 80}},
		{"seteuid preserves real and saved user IDs", elevated, dserver_credential_seteuid, 501, 0,
			dtape_credential_success, {501, 501, 0, 20, 80, 80}},
		{"guest root may set an unrelated effective user ID", elevated, dserver_credential_seteuid, 502, 0,
			dtape_credential_success, {501, 502, 0, 20, 80, 80}},
		{"unprivileged setuid to the real ID preserves the saved ID", {501, 502, 503, 20, 20, 20}, dserver_credential_setuid, 501, 0,
			dtape_credential_success, {501, 501, 503, 20, 20, 20}},
		{"saved user ID permits restoring effective guest root", dropped, dserver_credential_seteuid, 0, 0,
			dtape_credential_success, {501, 0, 0, 20, 20, 80}},
		{"setuid can restore a saved user ID without replacing real or saved IDs", dropped, dserver_credential_setuid, 0, 0,
			dtape_credential_success, {501, 0, 0, 20, 20, 80}},
		{"setuid to the current effective user ID permanently commits it", dropped, dserver_credential_setuid, 501, 0,
			dtape_credential_success, {501, 501, 501, 20, 20, 80}},
		{"ordinary setuid cannot acquire unrelated identity", ordinary, dserver_credential_setuid, 0, 0,
			dtape_credential_denied, ordinary},
		{"ordinary seteuid cannot acquire unrelated identity", ordinary, dserver_credential_seteuid, 502, 0,
			dtape_credential_denied, ordinary},
		{"setgid commits all three group IDs for guest root", elevated, dserver_credential_setgid, 81, 0,
			dtape_credential_success, {501, 0, 0, 81, 81, 81}},
		{"setegid preserves real and saved group IDs", elevated, dserver_credential_setegid, 20, 0,
			dtape_credential_success, {501, 0, 0, 20, 20, 80}},
		{"guest root may set an unrelated effective group ID", elevated, dserver_credential_setegid, 81, 0,
			dtape_credential_success, {501, 0, 0, 20, 81, 80}},
		{"unprivileged setgid to the real ID preserves the saved ID", {501, 501, 501, 20, 80, 90}, dserver_credential_setgid, 20, 0,
			dtape_credential_success, {501, 501, 501, 20, 20, 90}},
		{"saved group ID permits effective group restoration", dropped, dserver_credential_setegid, 80, 0,
			dtape_credential_success, {501, 501, 0, 20, 80, 80}},
		{"setgid can restore a saved group ID without replacing real or saved IDs", dropped, dserver_credential_setgid, 80, 0,
			dtape_credential_success, {501, 501, 0, 20, 80, 80}},
		{"setgid to the current effective group ID permanently commits it", dropped, dserver_credential_setgid, 20, 0,
			dtape_credential_success, {501, 501, 0, 20, 20, 20}},
		{"group zero alone does not authorize an unrelated group", {501, 501, 501, 20, 0, 0}, dserver_credential_setegid, 81, 0,
			dtape_credential_denied, {501, 501, 501, 20, 0, 0}},
		{"ordinary setgid cannot acquire unrelated group", ordinary, dserver_credential_setgid, 80, 0,
			dtape_credential_denied, ordinary},
		{"ordinary setegid cannot acquire unrelated group", ordinary, dserver_credential_setegid, 80, 0,
			dtape_credential_denied, ordinary},
		{"high unsigned user IDs are not signed-range errors", elevated, dserver_credential_setuid, UINT32_MAX - 1, 0,
			dtape_credential_success, {UINT32_MAX - 1, UINT32_MAX - 1, UINT32_MAX - 1, 20, 80, 80}},
		{"high unsigned group IDs are not signed-range errors", elevated, dserver_credential_setgid, UINT32_MAX - 1, 0,
			dtape_credential_success, {501, 0, 0, UINT32_MAX - 1, UINT32_MAX - 1, UINT32_MAX - 1}},
		{"setuid rejects the all-ones invalid ID", elevated, dserver_credential_setuid, UINT32_MAX, 0,
			dtape_credential_invalid, elevated},
		{"seteuid rejects the all-ones invalid ID", elevated, dserver_credential_seteuid, UINT32_MAX, 0,
			dtape_credential_invalid, elevated},
		{"setgid rejects the all-ones invalid ID", elevated, dserver_credential_setgid, UINT32_MAX, 0,
			dtape_credential_invalid, elevated},
		{"setegid rejects the all-ones invalid ID", elevated, dserver_credential_setegid, UINT32_MAX, 0,
			dtape_credential_invalid, elevated},
		{"single-ID operations reject their reserved operand", elevated, dserver_credential_setuid, 502, 1,
			dtape_credential_invalid, elevated},
		// Intentional unsupported expectations at 1eb530e4 are retained in the
		// old-contract receipt in credential-pairs.md. This is explicit activation
		// of the approved pair contract; the denial and invalid-input rows stay.
		{"setreuid commits the approved real/effective/saved pair contract", elevated, dserver_credential_setreuid, UINT32_MAX, 501,
			dtape_credential_success, {501, 501, 501, 20, 80, 80}},
		{"setregid accepts explicit current real while preserving effective group", elevated, dserver_credential_setregid, 20, UINT32_MAX,
			dtape_credential_success, elevated},
	};
	for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
		const struct transition* c = &cases[index];
		dtape_task_t task;
		new_task(&task, 123, NULL);
		task.credentials = c->before;
		task.xnu_task.sec_token = (security_token_t){{c->before.effective_uid, c->before.effective_gid}};
		task.xnu_task.audit_token = (audit_token_t){{91, c->before.effective_uid, c->before.effective_gid,
			c->before.real_uid, c->before.real_gid, 123, 92, 93}};
		security_token_t old_security = task.xnu_task.sec_token;
		audit_token_t old_audit = task.xnu_task.audit_token;
		dtape_credentials_t result;
		dtape_credential_status_t status = dtape_task_credentials(&task, c->operation, c->first, c->second, &result);
		CHECK(status == c->status && equal_credentials(&result, &c->after) &&
			equal_credentials(&task.credentials, &c->after), c->description);
		CHECK(dtape_task_is_tainted(&task) == !equal_credentials(&c->before, &c->after),
			"only an actual successful ID change taints the initially clean fixture");
		CHECK(task.xnu_task.sec_token.val[0] == result.effective_uid &&
			task.xnu_task.sec_token.val[1] == result.effective_gid &&
			task.xnu_task.audit_token.val[1] == result.effective_uid &&
			task.xnu_task.audit_token.val[2] == result.effective_gid &&
			task.xnu_task.audit_token.val[3] == result.real_uid &&
			task.xnu_task.audit_token.val[4] == result.real_gid &&
			task.xnu_task.audit_token.val[0] == 91 && task.xnu_task.audit_token.val[5] == 123 &&
			task.xnu_task.audit_token.val[6] == 92 && task.xnu_task.audit_token.val[7] == 93,
			"credential tokens agree and unrelated audit fields are preserved");
		bool tokens_changed = memcmp(&old_security, &task.xnu_task.sec_token, sizeof(old_security)) != 0 ||
			memcmp(&old_audit, &task.xnu_task.audit_token, sizeof(old_audit)) != 0;
		CHECK(task.notifications == (unsigned int)tokens_changed,
			"only a token change publishes a shared-queue notification after unlocking");
		pthread_mutex_destroy(&task.xnu_task.lock);
	}
}

static void* change_effective_uid(void* context) {
	dtape_task_t* task = context;
	for (int index = 0; index < 20000; ++index) {
		dtape_credentials_t result;
		if (dtape_task_credentials(task, dserver_credential_seteuid, (index & 1) ? 501 : 502, 0, &result) !=
			dtape_credential_success || result.real_uid != 501 || result.saved_uid != 502) abort();
	}
	return NULL;
}

static void test_typed_lifecycle_and_publication(void) {
	dtape_task_t task;
	new_task(&task, 71, NULL);
	dtape_credentials_t result;
	// Deliberately inject stale tokens. Coherent production writers must not make
	// the read-only/non-repair regression disappear by silently fixing its setup.
	const dtape_credentials_t ordinary = {501, 501, 501, 20, 20, 20};
	task.credentials = ordinary;
	task.xnu_task.sec_token = KERNEL_SECURITY_TOKEN;
	task.xnu_task.audit_token = (audit_token_t){{91, 0, 1, 0, 0, 71, 92, 93}};
	const security_token_t stale_security = task.xnu_task.sec_token;
	const audit_token_t stale_audit = task.xnu_task.audit_token;
	dtape_task_get_credentials(&task, &result);
	CHECK(result.effective_uid == 501 && result.effective_gid == 20 && equal_credentials(&task.credentials, &ordinary) &&
		memcmp(&stale_security, &task.xnu_task.sec_token, sizeof(stale_security)) == 0 &&
		memcmp(&stale_audit, &task.xnu_task.audit_token, sizeof(stale_audit)) == 0 &&
		!task.credentials_tainted && task.notifications == 0,
		"a task snapshot neither repairs adversarial tokens nor taints or publishes");
	CHECK(dtape_task_credentials(&task, dserver_credential_get, 0, 0, &result) == dtape_credential_success &&
		equal_credentials(&result, &ordinary) && equal_credentials(&task.credentials, &ordinary) &&
		memcmp(&stale_security, &task.xnu_task.sec_token, sizeof(stale_security)) == 0 &&
		memcmp(&stale_audit, &task.xnu_task.audit_token, sizeof(stale_audit)) == 0 &&
		!task.credentials_tainted && task.notifications == 0,
		"typed GET remains read-only even when the stored security and audit tokens are stale");
	CHECK(dtape_task_credentials(&task, dserver_credential_seteuid, 501, 0, &result) == dtape_credential_success &&
		equal_credentials(&result, &ordinary) && credential_tokens_match(&task) &&
		task.xnu_task.audit_token.val[0] == 91 && task.xnu_task.audit_token.val[6] == 92 &&
		task.xnu_task.audit_token.val[7] == 93 && !task.credentials_tainted && task.notifications == 1,
		"an accepted typed setter publishes aligned tokens even when IDs do not change");
	CHECK(dtape_task_credentials(&task, dserver_credential_seteuid, 501, 0, &result) == dtape_credential_success &&
		credential_tokens_match(&task) && !task.credentials_tainted && task.notifications == 1,
		"a subsequent coherent no-op neither taints nor republishes tokens");
	// An explicit fixture represents entry from a future validated set-ID exec.
	task.credentials = (dtape_credentials_t){501, 0, 0, 20, 20, 20};
	CHECK(dtape_task_credentials(&task, dserver_credential_seteuid, 501, 0, &result) == dtape_credential_success &&
		dtape_task_credentials(&task, dserver_credential_seteuid, 0, 0, &result) == dtape_credential_success,
		"a temporary drop can restore its saved guest root identity");
	CHECK(dtape_task_credentials(&task, dserver_credential_setuid, 501, 0, &result) == dtape_credential_success &&
		dtape_task_credentials(&task, dserver_credential_seteuid, 0, 0, &result) == dtape_credential_denied &&
		result.real_uid == 501 && result.effective_uid == 501 && result.saved_uid == 501,
		"a permanent drop cannot restore its former saved guest root identity");

	task.credentials = (dtape_credentials_t){501, 501, 502, 20, 20, 20};
	pthread_t writer;
	if (pthread_create(&writer, NULL, change_effective_uid, &task) != 0) abort();
	bool coherent = true;
	for (int index = 0; index < 20000; ++index) {
		// Observe both views under their actual shared lock, while the real
		// operation implementation updates them on another native thread.
		task_lock(&task.xnu_task);
		const dtape_credentials_t* c = &task.credentials;
		if (c->real_uid != 501 || c->saved_uid != 502 ||
			(c->effective_uid != 501 && c->effective_uid != 502) ||
			task.xnu_task.sec_token.val[0] != c->effective_uid ||
			task.xnu_task.audit_token.val[1] != c->effective_uid ||
			task.xnu_task.audit_token.val[3] != c->real_uid) coherent = false;
		task_unlock(&task.xnu_task);
	}
	if (pthread_join(writer, NULL) != 0) abort();
	CHECK(coherent, "concurrent typed transitions publish coherent state and credential tokens");
	pthread_mutex_destroy(&task.xnu_task.lock);
}

static void test_token_and_effective_uid_readers(void) {
	dtape_task_t task;
	new_task(&task, 70, NULL);
	// Preserve the stale-root authorization regression independently of any writer.
	task.credentials = (dtape_credentials_t){501, 501, 501, 20, 20, 20};
	task.xnu_task.sec_token = KERNEL_SECURITY_TOKEN;
	CHECK(dtape_task_effective_uid(&task.xnu_task) == 501 &&
		memcmp(&task.xnu_task.sec_token, &KERNEL_SECURITY_TOKEN, sizeof(KERNEL_SECURITY_TOKEN)) == 0 && task.notifications == 0,
		"an explicitly stale kernel token neither grants effective root privilege nor gets repaired by the reader");
	task.credentials.real_uid = task.credentials.saved_uid = 0;
	CHECK(dtape_task_effective_uid(&task.xnu_task) == 501,
		"real and saved root IDs do not grant effective root privilege");
	dtape_credentials_t result;
	CHECK(dtape_task_credentials(&task, dserver_credential_seteuid, 0, 0, &result) == dtape_credential_success &&
		dtape_task_effective_uid(&task.xnu_task) == 0,
		"restoring the saved effective root ID restores the authorization view");
	CHECK(dtape_task_credentials(&task, dserver_credential_setuid, UINT32_MAX - 1, 0, &result) == dtape_credential_success &&
		dtape_task_effective_uid(&task.xnu_task) == UINT32_MAX - 1,
		"high unsigned effective IDs are preserved and remain unprivileged");

	task.xnu_task.audit_token.val[0] = 123;
	task.xnu_task.audit_token.val[6] = 456;
	task.xnu_task.audit_token.val[7] = 789;
	security_token_t security;
	audit_token_t audit;
	dtape_task_copy_tokens(&task.xnu_task, &security, &audit);
	CHECK(memcmp(&security, &task.xnu_task.sec_token, sizeof(security)) == 0 &&
		memcmp(&audit, &task.xnu_task.audit_token, sizeof(audit)) == 0,
		"a token snapshot preserves every security and audit word");
	memset(&audit, 0, sizeof(audit));
	dtape_task_copy_tokens(&task.xnu_task, NULL, &audit);
	CHECK(memcmp(&audit, &task.xnu_task.audit_token, sizeof(audit)) == 0,
		"an audit-only query copies the complete token");
	memset(&security, 0, sizeof(security));
	dtape_task_copy_tokens(&task.xnu_task, &security, NULL);
	CHECK(memcmp(&security, &task.xnu_task.sec_token, sizeof(security)) == 0,
		"a security-only query copies the complete token");
	pthread_mutex_destroy(&task.xnu_task.lock);
}

struct token_read_gate {
	dtape_task_t* task;
	pthread_mutex_t lock;
	pthread_cond_t changed;
	bool attempted, finished;
	security_token_t security;
	audit_token_t audit;
};

static void mark_token_lock_attempt(void* context) {
	struct token_read_gate* gate = context;
	pthread_mutex_lock(&gate->lock);
	gate->attempted = true;
	pthread_cond_signal(&gate->changed);
	pthread_mutex_unlock(&gate->lock);
}

static void* read_tokens_during_update(void* context) {
	struct token_read_gate* gate = context;
	dtape_task_copy_tokens(&gate->task->xnu_task, &gate->security, &gate->audit);
	pthread_mutex_lock(&gate->lock);
	gate->finished = true;
	pthread_cond_signal(&gate->changed);
	pthread_mutex_unlock(&gate->lock);
	return NULL;
}

static void test_token_snapshot_waits_for_complete_update(void) {
	dtape_task_t task;
	new_task(&task, 71, NULL);
	struct token_read_gate gate = {.task = &task, .lock = PTHREAD_MUTEX_INITIALIZER, .changed = PTHREAD_COND_INITIALIZER};
	const security_token_t security_after = {{501, 20}};
	const audit_token_t audit_after = {{123, 501, 20, 501, 20, 71, 456, 789}};

	// Pause a legal writer midway through its locked transaction. The fixture's
	// lock hook signals a reader attempt without needing a scheduling delay.
	task_lock(&task.xnu_task);
	task.xnu_task.sec_token = security_after;
	task.xnu_task.before_lock = mark_token_lock_attempt;
	task.xnu_task.before_lock_context = &gate;
	pthread_t reader;
	if (pthread_create(&reader, NULL, read_tokens_during_update, &gate) != 0) abort();
	pthread_mutex_lock(&gate.lock);
	while (!gate.attempted && !gate.finished) pthread_cond_wait(&gate.changed, &gate.lock);
	bool waited = gate.attempted && !gate.finished;
	pthread_mutex_unlock(&gate.lock);
	task.xnu_task.audit_token = audit_after;
	task_unlock(&task.xnu_task);
	if (pthread_join(reader, NULL) != 0) abort();
	task.xnu_task.before_lock = NULL;
	CHECK(waited, "a reader waits for an in-progress credential token transaction");
	CHECK(memcmp(&gate.security, &security_after, sizeof(security_after)) == 0 &&
		memcmp(&gate.audit, &audit_after, sizeof(audit_after)) == 0,
		"both returned tokens belong to the completed transaction");
	pthread_cond_destroy(&gate.changed);
	pthread_mutex_destroy(&gate.lock);
	pthread_mutex_destroy(&task.xnu_task.lock);
}

static void test_concurrent_token_readers(void) {
	dtape_task_t task;
	new_task(&task, 72, NULL);
	task.credentials = (dtape_credentials_t){501, 501, 502, 20, 20, 20};
	dtape_credentials_t result;
	dtape_task_credentials(&task, dserver_credential_seteuid, 501, 0, &result);
	pthread_t writer;
	if (pthread_create(&writer, NULL, change_effective_uid, &task) != 0) abort();
	bool coherent = true;
	for (int index = 0; index < 20000; ++index) {
		security_token_t security;
		audit_token_t audit;
		dtape_task_copy_tokens(&task.xnu_task, &security, &audit);
		if ((security.val[0] != 501 && security.val[0] != 502) || security.val[0] != audit.val[1] ||
			security.val[1] != 20 || audit.val[2] != 20 || audit.val[3] != 501 || audit.val[4] != 20 ||
			audit.val[5] != 72) coherent = false;
	}
	if (pthread_join(writer, NULL) != 0) abort();
	CHECK(coherent, "real typed setters and token readers never expose a mixed effective identity");
	pthread_mutex_destroy(&task.xnu_task.lock);
}

static void fixture_credentials(dtape_task_t* task, dtape_credentials_t values) {
	// Independent unit states isolate which single field changes. This does not
	// claim that an elevated fixture was reached by a trusted set-ID exec.
	task->credentials = values;
	task->xnu_task.sec_token = (security_token_t){{values.effective_uid, values.effective_gid}};
	task->xnu_task.audit_token.val[1] = values.effective_uid;
	task->xnu_task.audit_token.val[2] = values.effective_gid;
	task->xnu_task.audit_token.val[3] = values.real_uid;
	task->xnu_task.audit_token.val[4] = values.real_gid;
}

static void test_taint_changes(void) {
	struct change {
		const char* description;
		dtape_credentials_t before;
		uint32_t operation, value;
		bool saved_only;
	} cases[] = {
		{"changing only the real UID taints", {501, 502, 502, 20, 20, 20}, dserver_credential_setuid, 502, false},
		{"changing only the effective UID taints", {501, 0, 0, 20, 20, 20}, dserver_credential_seteuid, 501, false},
		{"changing only the saved UID taints", {501, 501, 0, 20, 20, 20}, dserver_credential_setuid, 501, true},
		{"changing only the real GID taints", {0, 0, 0, 20, 80, 80}, dserver_credential_setgid, 80, false},
		{"changing only the effective GID taints", {0, 0, 0, 20, 80, 80}, dserver_credential_setegid, 20, false},
		{"changing only the saved GID taints", {0, 0, 0, 20, 20, 80}, dserver_credential_setgid, 20, true},
	};
	for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
		const struct change* c = &cases[index];
		dtape_task_t task;
		new_task(&task, 81, NULL);
		fixture_credentials(&task, c->before);
		dtape_credentials_t result;
		CHECK(dtape_task_credentials(&task, c->operation, c->value, 0, &result) == dtape_credential_success &&
			dtape_task_is_tainted(&task), c->description);
		if (c->saved_only) CHECK(task.notifications == 0, "saved-ID-only taint does not depend on a token publication");
		pthread_mutex_destroy(&task.xnu_task.lock);

		new_task(&task, 82, NULL);
		fixture_credentials(&task, c->before);
		bool group = c->operation == dserver_credential_setgid || c->operation == dserver_credential_setegid;
		CHECK(dtape_task_credentials(&task, group ? dserver_credential_setregid : dserver_credential_setreuid,
			c->value, c->value, &result) == dtape_credential_success && dtape_task_is_tainted(&task),
			"paired setters also taint a changed real/effective/saved ID");
		pthread_mutex_destroy(&task.xnu_task.lock);
	}

	dtape_task_t clean;
	new_task(&clean, 83, NULL);
	CHECK(!dtape_task_is_tainted(&clean), "initial task state is untainted");
	dtape_credentials_t unchanged;
	CHECK(dtape_task_credentials(&clean, dserver_credential_get, 0, 0, &unchanged) == dtape_credential_success &&
		!dtape_task_is_tainted(&clean), "an initial query does not taint");
	const uint32_t no_ops[] = {dserver_credential_setuid, dserver_credential_seteuid, dserver_credential_setgid, dserver_credential_setegid};
	for (size_t index = 0; index < sizeof(no_ops) / sizeof(no_ops[0]); ++index) {
		dtape_credentials_t result;
		CHECK(dtape_task_credentials(&clean, no_ops[index], 0, 0, &result) == dtape_credential_success &&
			!dtape_task_is_tainted(&clean), "a typed no-op, including token alignment, does not taint");
	}
	// Production allocation is not zero-filled. Initialization must explicitly
	// assign this field rather than relying on the host fixture's memset.
	clean.credentials_tainted = true;
	dtape_task_initialize_credentials(&clean, NULL);
	CHECK(!dtape_task_is_tainted(&clean), "initialization explicitly initializes taint even when prior storage was dirty");
	pthread_mutex_destroy(&clean.xnu_task.lock);
}

static void test_taint_lifecycle(void) {
	dtape_task_t parent, child;
	new_task(&parent, 90, NULL);
	new_task(&child, 91, &parent);
	CHECK(!dtape_task_is_tainted(&child), "fork copies an untainted parent as untainted");
	dtape_credentials_t result;
	CHECK(dtape_task_credentials(&child, dserver_credential_seteuid, 501, 0, &result) == dtape_credential_success &&
		dtape_task_is_tainted(&child) && !dtape_task_is_tainted(&parent), "child ID changes taint the child independently of its parent");
	CHECK(dtape_task_credentials(&child, dserver_credential_seteuid, 0, 0, &result) == dtape_credential_success &&
		dtape_task_is_tainted(&child), "restoring all original IDs does not clear taint");
	dtape_task_credentials_on_exec(&child);
	CHECK(dtape_task_is_tainted(&child), "current exec handling conservatively preserves taint even when all IDs match");
	dtape_task_credentials_on_exec(&parent);
	CHECK(!dtape_task_is_tainted(&parent), "an unchanged untainted task remains untainted through current exec handling");
	pthread_mutex_destroy(&child.xnu_task.lock);

	fixture_drop_ids(&parent, 501, 20);
	new_task(&child, 92, &parent);
	CHECK(dtape_task_is_tainted(&parent) && dtape_task_is_tainted(&child), "fork inherits typed credential-change taint");
	CHECK(dtape_task_credentials(&child, dserver_credential_seteuid, 0, 0, &result) == dtape_credential_denied &&
		dtape_task_is_tainted(&child), "a rejected call cannot clear existing taint");
	pthread_mutex_destroy(&child.xnu_task.lock);
	pthread_mutex_destroy(&parent.xnu_task.lock);
}

// These are real plan/apply operations on the existing host task container.
// Seeding distinct IDs does not supply executable provenance or qualify a
// privileged guest transition; Process must establish that authority separately.
static void exec_plan_task(dtape_task_t* task, bool tainted) {
	prepare_task(task, 120);
	task->credentials = (dtape_credentials_t){501, 502, 503, 20, 21, 22};
	task->credentials_tainted = tainted;
	task->xnu_task.sec_token = (security_token_t){{502, 21}};
	task->xnu_task.audit_token = (audit_token_t){{777, 502, 21, 501, 20, 120, 888, 999}};
}

static void check_exec_plan_refusal(dtape_task_t* task, const dtape_exec_credential_plan_t* plan,
	const char* label) {
	const dtape_credentials_t before = task->credentials;
	const security_token_t security = task->xnu_task.sec_token;
	const audit_token_t audit = task->xnu_task.audit_token;
	const bool tainted = task->credentials_tainted;
	const unsigned notifications = task->notifications;
	bool publish = true;
	CHECK(!dtape_task_apply_exec_credentials_locked(task, plan, &publish) && !publish &&
		equal_credentials(&task->credentials, &before) && task->credentials_tainted == tainted &&
		memcmp(&security, &task->xnu_task.sec_token, sizeof(security)) == 0 &&
		memcmp(&audit, &task->xnu_task.audit_token, sizeof(audit)) == 0 &&
		task->notifications == notifications, label);
}

static void test_exec_plans(void) {
	const struct {
		const char* name;
		uint32_t mode;
		dtape_exec_credential_policy_t policy;
		dtape_credentials_t after;
	} accepted[] = {
		{"ordinary", 0755, dtape_exec_credential_policy_ordinary, {501, 502, 502, 20, 21, 21}},
		{"setuid", 04755, dtape_exec_credential_policy_trusted_set_id, {501, 0, 0, 20, 21, 21}},
		{"setgid", 02755, dtape_exec_credential_policy_trusted_set_id, {501, 502, 502, 20, 80, 80}},
		{"setuid+setgid", 06755, dtape_exec_credential_policy_trusted_set_id, {501, 0, 0, 20, 80, 80}},
	};
	for (size_t index = 0; index < sizeof(accepted) / sizeof(accepted[0]); ++index) {
		dtape_task_t task;
		exec_plan_task(&task, index == 0);
		const dtape_credentials_t before = task.credentials;
		const security_token_t security = task.xnu_task.sec_token;
		const audit_token_t audit = task.xnu_task.audit_token;
		dtape_exec_credential_plan_t plan = {0};
		char label[128];
		task_lock(&task.xnu_task);
		snprintf(label, sizeof(label), "%s planning preserves six IDs, saved IDs, tokens and taint", accepted[index].name);
		CHECK(dtape_task_plan_exec_credentials_locked(&task, 0, 80, accepted[index].mode,
			accepted[index].policy, &plan) && equal_credentials(&task.credentials, &before) &&
			equal_credentials(&plan.before, &before) && plan.before_tainted == (index == 0) &&
			task.credentials_tainted == (index == 0) && task.notifications == 0 &&
			memcmp(&security, &task.xnu_task.sec_token, sizeof(security)) == 0 &&
			memcmp(&audit, &task.xnu_task.audit_token, sizeof(audit)) == 0, label);
		bool publish = false;
		snprintf(label, sizeof(label), "%s apply commits resulting effective/saved IDs and preserves real IDs", accepted[index].name);
		CHECK(dtape_task_apply_exec_credentials_locked(&task, &plan, &publish) &&
			equal_credentials(&task.credentials, &accepted[index].after) &&
			task.credentials_tainted && publish == (index != 0), label);
		snprintf(label, sizeof(label), "%s apply aligns tokens without publishing under the task lock", accepted[index].name);
		CHECK(credential_tokens_match(&task) && task.xnu_task.audit_token.val[0] == 777 &&
			task.xnu_task.audit_token.val[6] == 888 && task.xnu_task.audit_token.val[7] == 999 &&
			task.notifications == 0, label);
		task_unlock(&task.xnu_task);
		if (publish) dtape_task_publish_credentials(&task);
		snprintf(label, sizeof(label), "%s publication runs after unlock only when token IDs changed", accepted[index].name);
		CHECK(task.notifications == (index != 0), label);
		pthread_mutex_destroy(&task.xnu_task.lock);
	}

	const char* stale_names[] = {"real UID", "effective UID", "saved UID", "real GID", "effective GID", "saved GID", "taint"};
	for (size_t index = 0; index < sizeof(stale_names) / sizeof(stale_names[0]); ++index) {
		dtape_task_t task;
		exec_plan_task(&task, false);
		dtape_exec_credential_plan_t plan;
		task_lock(&task.xnu_task);
		if (!dtape_task_plan_exec_credentials_locked(&task, 0, 80, 06755,
			dtape_exec_credential_policy_trusted_set_id, &plan)) abort();
		uint32_t* ids[] = {&task.credentials.real_uid, &task.credentials.effective_uid,
			&task.credentials.saved_uid, &task.credentials.real_gid, &task.credentials.effective_gid,
			&task.credentials.saved_gid};
		if (index < 6) ++*ids[index]; else task.credentials_tainted = true;
		char label[128];
		snprintf(label, sizeof(label), "stale %s refuses without changing task state or publishing", stale_names[index]);
		check_exec_plan_refusal(&task, &plan, label);
		task_unlock(&task.xnu_task);
		pthread_mutex_destroy(&task.xnu_task.lock);
	}

	dtape_task_t task;
	exec_plan_task(&task, false);
	const struct {
		const char* name;
		uint32_t uid, gid, mode;
		dtape_exec_credential_policy_t policy;
	} invalid[] = {
		{"invalid owner", UINT32_MAX, 80, 06755, dtape_exec_credential_policy_trusted_set_id},
		{"invalid group", 0, UINT32_MAX, 06755, dtape_exec_credential_policy_trusted_set_id},
		{"non-permission mode bits", 0, 80, 0100755, dtape_exec_credential_policy_trusted_set_id},
		{"restricted without set-ID", 0, 80, 0755, dtape_exec_credential_policy_trusted_set_id},
		{"restricted sticky only", 0, 80, 01755, dtape_exec_credential_policy_trusted_set_id},
		{"ordinary setuid", 0, 80, 04755, dtape_exec_credential_policy_ordinary},
		{"ordinary setgid", 0, 80, 02755, dtape_exec_credential_policy_ordinary},
		{"unknown policy", 0, 80, 0755, (dtape_exec_credential_policy_t)99},
	};
	task_lock(&task.xnu_task);
	for (size_t index = 0; index < sizeof(invalid) / sizeof(invalid[0]); ++index) {
		dtape_exec_credential_plan_t output;
		memset(&output, 0xa5, sizeof(output));
		unsigned char before[sizeof(output)];
		memcpy(before, &output, sizeof(output));
		char label[128];
		snprintf(label, sizeof(label), "%s planning refuses without replacing its output", invalid[index].name);
		CHECK(!dtape_task_plan_exec_credentials_locked(&task, invalid[index].uid, invalid[index].gid,
			invalid[index].mode, invalid[index].policy, &output) && memcmp(before, &output, sizeof(output)) == 0, label);
		const dtape_exec_credential_plan_t plan = {task.credentials, invalid[index].uid, invalid[index].gid,
			invalid[index].mode, invalid[index].policy, task.credentials_tainted};
		snprintf(label, sizeof(label), "%s apply refuses without changing task state or publishing", invalid[index].name);
		check_exec_plan_refusal(&task, &plan, label);
	}
	uint32_t* ids[] = {&task.credentials.real_uid, &task.credentials.effective_uid, &task.credentials.saved_uid,
		&task.credentials.real_gid, &task.credentials.effective_gid, &task.credentials.saved_gid};
	for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); ++i) {
		const uint32_t prior = *ids[i];
		*ids[i] = UINT32_MAX;
		dtape_exec_credential_plan_t output = {0};
		CHECK(!dtape_task_plan_exec_credentials_locked(&task, 0, 80, 06755,
			dtape_exec_credential_policy_trusted_set_id, &output) && !output.executable_mode,
			"reserved baseline refuses restricted planning");
		const dtape_exec_credential_plan_t plan = {task.credentials, 0, 80, 06755,
			dtape_exec_credential_policy_trusted_set_id, task.credentials_tainted};
		check_exec_plan_refusal(&task, &plan, "matching reserved baseline refuses restricted commit");
		*ids[i] = prior;
	}
	task_unlock(&task.xnu_task);
	pthread_mutex_destroy(&task.xnu_task.lock);
}

// Exercise the two existing ordinary completion routes on identical coherent
// input values. Expected tuples are independent of the production helper.
// This is a host-only value parity check, not executable identity evidence.
static void test_ordinary_exec_completion_parity(void) {
	const struct {
		dtape_credentials_t before, after;
	} cases[] = {
		{{501, 501, 501, 20, 20, 20}, {501, 501, 501, 20, 20, 20}},
		{{501, 502, 503, 20, 21, 22}, {501, 502, 502, 20, 21, 21}},
		{{501, 502, 502, 20, 21, 22}, {501, 502, 502, 20, 21, 21}},
		{{501, 502, 503, 20, 21, 21}, {501, 502, 502, 20, 21, 21}},
		{{UINT32_MAX - 1, UINT32_MAX - 2, 503, 20, 21, 22},
		 {UINT32_MAX - 1, UINT32_MAX - 2, UINT32_MAX - 2, 20, 21, 21}},
		{{501, 502, 503, UINT32_MAX - 1, UINT32_MAX - 2, 22},
		 {501, 502, 502, UINT32_MAX - 1, UINT32_MAX - 2, UINT32_MAX - 2}},
	};
	for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
		for (unsigned history = 0; history <= 1; ++history) {
			dtape_task_t planned, legacy;
			dtape_task_t* tasks[] = {&planned, &legacy};
			const dtape_credentials_t before = cases[index].before;
			const security_token_t security = {{before.effective_uid, before.effective_gid}};
			const audit_token_t audit = {{777, before.effective_uid, before.effective_gid,
				before.real_uid, before.real_gid, 120, 888, 999}};
			for (size_t route = 0; route < sizeof(tasks) / sizeof(tasks[0]); ++route) {
				prepare_task(tasks[route], 120);
				tasks[route]->credentials = before;
				tasks[route]->credentials_tainted = history != 0;
				tasks[route]->xnu_task.sec_token = security;
				tasks[route]->xnu_task.audit_token = audit;
			}
			dtape_exec_credential_plan_t plan;
			bool publish = true;
			task_lock(&planned.xnu_task);
			bool prepared = dtape_task_plan_exec_credentials_locked(&planned, 501, 20,
				0755, dtape_exec_credential_policy_ordinary, &plan);
			bool applied = prepared && dtape_task_apply_exec_credentials_locked(&planned, &plan, &publish);
			task_unlock(&planned.xnu_task);
			dtape_task_credentials_on_exec(&legacy);
			char label[160];
			snprintf(label, sizeof(label), "ordinary completion parity case %zu history %u: independent tuple", index, history);
			CHECK(applied && equal_credentials(&planned.credentials, &cases[index].after) &&
				equal_credentials(&legacy.credentials, &cases[index].after), label);
			snprintf(label, sizeof(label), "ordinary completion parity case %zu history %u: tokens, history and notifications", index, history);
			CHECK(!publish && planned.notifications == 0 && legacy.notifications == 0 &&
				planned.credentials_tainted == (history != 0) && legacy.credentials_tainted == (history != 0) &&
				memcmp(&planned.xnu_task.sec_token, &security, sizeof(security)) == 0 &&
				memcmp(&legacy.xnu_task.sec_token, &security, sizeof(security)) == 0 &&
				memcmp(&planned.xnu_task.audit_token, &audit, sizeof(audit)) == 0 &&
				memcmp(&legacy.xnu_task.audit_token, &audit, sizeof(audit)) == 0, label);
			pthread_mutex_destroy(&planned.xnu_task.lock);
			pthread_mutex_destroy(&legacy.xnu_task.lock);
		}
	}
}

int main(int argc, char** argv) {
	if (argc > 1 && strcmp(argv[1], "operations") == 0) {
		test_typed_operations();
		test_typed_lifecycle_and_publication();
	} else if (argc > 1 && strcmp(argv[1], "readers") == 0) {
		alarm(20);
		test_token_and_effective_uid_readers();
		test_token_snapshot_waits_for_complete_update();
		test_concurrent_token_readers();
	} else if (argc > 1 && strcmp(argv[1], "taint") == 0) {
		test_taint_changes();
		test_taint_lifecycle();
	} else if (argc > 1 && strcmp(argv[1], "exec-plans") == 0) {
		alarm(20);
		test_exec_plans();
		test_ordinary_exec_completion_parity();
	} else {
		test_numeric_credential_equality();
		test_exec_baseline_equality();
		test_initial_and_typed_state();
		test_task_copy_and_exec_state();
		test_concurrent_snapshot();
	}
	printf("%s (%d failures)\n", failures ? "FAILED" : "OK", failures);
	return failures != 0;
}
