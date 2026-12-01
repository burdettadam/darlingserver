// Tests the real task-credentials.c with a pthread task lock. Public contracts and
// the boundary of this preparation step are recorded in tests/task-credentials.md.
#include <darlingserver/duct-tape/task.h>
#include <stdio.h>
#include <string.h>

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

static void new_task(dtape_task_t* task, uint32_t pid, dtape_task_t* parent) {
	memset(task, 0, sizeof(*task));
	task->saved_pid = pid;
	pthread_mutexattr_t attributes;
	if (pthread_mutexattr_init(&attributes) != 0 ||
		pthread_mutexattr_settype(&attributes, PTHREAD_MUTEX_ERRORCHECK) != 0 ||
		pthread_mutex_init(&task->xnu_task.lock, &attributes) != 0) abort();
	pthread_mutexattr_destroy(&attributes);
	dtape_task_initialize_credentials(task, parent);
}

static int equal_credentials(const dtape_credentials_t* left, const dtape_credentials_t* right) {
	return left->real_uid == right->real_uid && left->effective_uid == right->effective_uid &&
		left->saved_uid == right->saved_uid && left->real_gid == right->real_gid &&
		left->effective_gid == right->effective_gid && left->saved_gid == right->saved_gid;
}

static int legacy_effective_ids_match(const dtape_task_t* task) {
	const dtape_credentials_t* c = &task->credentials;
	return task->xnu_task.audit_token.val[1] == c->effective_uid &&
		task->xnu_task.audit_token.val[2] == c->effective_gid &&
		task->xnu_task.audit_token.val[5] == task->saved_pid;
}

static void test_initial_and_legacy_state(void) {
	dtape_task_t task, kernel;
	dtape_credentials_t snapshot;
	new_task(&kernel, 0, NULL);
	CHECK(memcmp(&kernel.xnu_task.sec_token, &KERNEL_SECURITY_TOKEN, sizeof(KERNEL_SECURITY_TOKEN)) == 0,
		"the kernel task retains its distinguished sender token");
	new_task(&task, 42, &kernel);
	dtape_task_get_credentials(&task, &snapshot);
	const dtape_credentials_t root = {0};
	CHECK(equal_credentials(&snapshot, &root), "the initial guest task starts with six root IDs");
	CHECK(legacy_effective_ids_match(&task), "initial internal IDs match the legacy effective-ID audit fields");

	int uid = -1, gid = -1;
	dtape_task_uidgid(&task, 501, 20, &uid, &gid);
	CHECK(uid == 0 && gid == 0, "legacy update returns the preceding effective IDs");
	dtape_task_get_credentials(&task, &snapshot);
	const dtape_credentials_t legacy = {501, 501, 501, 20, 20, 20};
	CHECK(equal_credentials(&snapshot, &legacy), "legacy updates preserve the client's collapsed identity");
	CHECK(legacy_effective_ids_match(&task), "legacy updates still publish the effective-ID audit fields");
	CHECK(memcmp(&task.xnu_task.sec_token, &KERNEL_SECURITY_TOKEN, sizeof(KERNEL_SECURITY_TOKEN)) == 0 &&
		task.xnu_task.audit_token.val[3] == 0 && task.xnu_task.audit_token.val[4] == 0,
		"preparation preserves legacy security-token and real-ID audit behavior");
	CHECK(task.notifications == 1, "a legacy update publishes the credential-token change");

	dtape_task_uidgid(&task, -1, -1, &uid, &gid);
	CHECK(uid == 501 && gid == 20, "legacy query returns the current effective IDs");
	CHECK(task.notifications == 1, "a read-only query does not publish a token change");

	dtape_task_uidgid(&task, -2, -1, NULL, NULL);
	dtape_task_get_credentials(&task, &snapshot);
	const dtape_credentials_t nobody = {UINT32_MAX - 1, UINT32_MAX - 1, UINT32_MAX - 1, 20, 20, 20};
	CHECK(equal_credentials(&snapshot, &nobody), "only minus one is a sentinel; nobody retains its unsigned ID");
	CHECK(legacy_effective_ids_match(&task), "high unsigned IDs retain the legacy effective-ID token values");

	dtape_task_uidgid(&task, -1, -2, NULL, NULL);
	dtape_task_get_credentials(&task, &snapshot);
	CHECK(snapshot.real_gid == UINT32_MAX - 1 && snapshot.effective_gid == UINT32_MAX - 1 &&
		snapshot.saved_gid == UINT32_MAX - 1 && snapshot.real_uid == UINT32_MAX - 1,
		"the same sentinel and unsigned-ID rules apply to groups");
	pthread_mutex_destroy(&task.xnu_task.lock);
	pthread_mutex_destroy(&kernel.xnu_task.lock);
}

static void test_task_copy_and_exec_state(void) {
	dtape_task_t parent, child;
	new_task(&parent, 50, NULL);
	// A fixture with distinct IDs represents a process after the forthcoming
	// typed operations. Legacy uidgid intentionally cannot express this state.
	parent.credentials = (dtape_credentials_t){501, 0, 0, 20, 80, 80};
	parent.xnu_task.sec_token = (security_token_t){{0, 80}};
	parent.xnu_task.audit_token = (audit_token_t){{501, 0, 80, 501, 20, 50, 77, 88}};
	new_task(&child, 51, &parent);
	CHECK(equal_credentials(&child.credentials, &parent.credentials), "a child task snapshot preserves all six IDs");
	CHECK(legacy_effective_ids_match(&child), "a child task snapshot retains effective IDs and records the child's PID");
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
	CHECK(legacy_effective_ids_match(&child), "saving effective IDs on exec preserves the legacy audit fields");
	CHECK(parent.credentials.saved_uid == 0 && parent.credentials.saved_gid == 80,
		"child exec does not alter the parent's saved IDs");
	CHECK(child.notifications == 0, "saving IDs alone does not publish unchanged Mach tokens");
	pthread_mutex_destroy(&child.xnu_task.lock);
	pthread_mutex_destroy(&parent.xnu_task.lock);
}

static void* change_credentials(void* context) {
	dtape_task_t* task = context;
	for (int index = 0; index < 20000; ++index) {
		if (index & 1) dtape_task_uidgid(task, 600, 700, NULL, NULL);
		else dtape_task_uidgid(task, 400, 500, NULL, NULL);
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
	dtape_task_uidgid(&parent, 400, 500, NULL, NULL);
	pthread_t writer;
	if (pthread_create(&writer, NULL, change_credentials, &parent) != 0) abort();
	int snapshots_ok = 1, child_copies_ok = 1;
	for (int index = 0; index < 20000; ++index) {
		dtape_credentials_t snapshot;
		dtape_task_get_credentials(&parent, &snapshot);
		if (!coherent_pair(&snapshot)) snapshots_ok = 0;
		dtape_task_initialize_credentials(&child, &parent);
		if (!coherent_pair(&child.credentials) || !legacy_effective_ids_match(&child)) child_copies_ok = 0;
	}
	if (pthread_join(writer, NULL) != 0) abort();
	CHECK(snapshots_ok, "concurrent readers never see a partially updated UID/GID tuple");
	CHECK(child_copies_ok, "task initialization copies credentials and tokens as one coherent snapshot");
	pthread_mutex_destroy(&child.xnu_task.lock);
	pthread_mutex_destroy(&parent.xnu_task.lock);
}

int main(void) {
	test_initial_and_legacy_state();
	test_task_copy_and_exec_state();
	test_concurrent_snapshot();
	printf("%s (%d failures)\n", failures ? "FAILED" : "OK", failures);
	return failures != 0;
}
