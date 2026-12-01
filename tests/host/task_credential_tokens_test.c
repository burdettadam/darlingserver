// Activation contract: deliberately fails while legacy Mach token behavior is
// preserved. Enable DSERVER_TEST_CREDENTIAL_TOKEN_ACTIVATION to discover it in CTest.
#include <darlingserver/duct-tape/task.h>
#include <stdio.h>
#include <string.h>

const security_token_t KERNEL_SECURITY_TOKEN = {{0, 1}};
const audit_token_t KERNEL_AUDIT_TOKEN = {{0}};

void dtape_sq_task_tokens_changed(dtape_task_t* task) {
	++task->notifications;
}

static int failures;
#define CHECK(condition, message) do { \
	int passed = !!(condition); \
	printf("%s %s\n", passed ? "PASS" : "FAIL", message); \
	if (!passed) ++failures; \
} while (0)

int main(void) {
	dtape_task_t task;
	memset(&task, 0, sizeof(task));
	task.saved_pid = 42;
	if (pthread_mutex_init(&task.xnu_task.lock, NULL) != 0) abort();
	dtape_task_initialize_credentials(&task, NULL);
	CHECK(task.xnu_task.sec_token.val[0] == 0 && task.xnu_task.sec_token.val[1] == 0,
		"an initial guest task reports its root UID and GID in its security token");
	dtape_task_uidgid(&task, 501, 20, NULL, NULL);
	CHECK(task.xnu_task.sec_token.val[0] == 501 && task.xnu_task.sec_token.val[1] == 20,
		"security-token effective IDs follow the process credentials");
	CHECK(task.xnu_task.audit_token.val[3] == 501 && task.xnu_task.audit_token.val[4] == 20,
		"audit-token real IDs follow the process credentials");
	CHECK(task.xnu_task.audit_token.val[1] == 501 && task.xnu_task.audit_token.val[2] == 20,
		"audit-token effective IDs follow the process credentials");
	pthread_mutex_destroy(&task.xnu_task.lock);
	printf("%s (%d failures)\n", failures ? "FAILED" : "OK", failures);
	return failures != 0;
}
