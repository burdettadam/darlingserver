// Real proc_getuid/proc_getgid adapters with the real locked credential reader.
// The proc-to-task mapping is a host-only stand-in, not a guest exec fixture.
#include <darlingserver/duct-tape/task.h>
#include <stdio.h>
#include <string.h>

const security_token_t KERNEL_SECURITY_TOKEN = {{0, 1}};
const audit_token_t KERNEL_AUDIT_TOKEN = {{0}};

struct proc { dtape_task_t* task; };
typedef struct proc* proc_t;
static dtape_task_t* dtape_task_for_proc(proc_t proc) { return proc->task; }
void dtape_sq_task_tokens_changed(dtape_task_t* task) { ++task->notifications; }

#include PROC_CREDENTIAL_READERS_INC

int main(void) {
	const dtape_credentials_t cases[] = {
		{501, 502, 503, 20, 21, 22},
		{0, 501, 0, 0, 21, 0},
		{501, 0, 503, 20, 0, 22},
		{1, UINT32_MAX - 1, 2, 3, UINT32_MAX - 2, 4},
	};
	int failures = 0;
	for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
		for (int tainted = 0; tainted <= 1; ++tainted) {
			dtape_task_t task = {0};
			task.credentials = cases[index];
			task.credentials_tainted = tainted;
			// Readers must neither derive IDs from stale tokens nor repair them.
			task.xnu_task.sec_token = KERNEL_SECURITY_TOKEN;
			task.xnu_task.audit_token = KERNEL_AUDIT_TOKEN;
			if (pthread_mutex_init(&task.xnu_task.lock, NULL) != 0) return 1;
			struct proc proc = {&task};
			const uint32_t uid = proc_getuid(&proc), gid = proc_getgid(&proc);
			const int correct = uid == cases[index].effective_uid && gid == cases[index].effective_gid &&
				memcmp(&task.credentials, &cases[index], sizeof(task.credentials)) == 0 &&
				memcmp(&task.xnu_task.sec_token, &KERNEL_SECURITY_TOKEN, sizeof(security_token_t)) == 0 &&
				memcmp(&task.xnu_task.audit_token, &KERNEL_AUDIT_TOKEN, sizeof(audit_token_t)) == 0 &&
				task.credentials_tainted == (bool)tainted && task.notifications == 0;
			printf("%s: distinct effective IDs, case %zu history %d, read-only state\n",
				correct ? "PASS" : "FAIL", index, tainted);
			failures += !correct;
			pthread_mutex_destroy(&task.xnu_task.lock);
		}
	}
	return failures != 0;
}
