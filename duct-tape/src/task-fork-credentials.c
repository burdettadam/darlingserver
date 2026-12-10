#include <darlingserver/duct-tape/fork-credentials.h>
#include <darlingserver/duct-tape/task.h>
#include <string.h>

void dtape_task_copy_fork_credentials_locked(dtape_task_t* task, dtape_fork_credentials_t* output, bool* tainted) {
	_Static_assert(sizeof(output->security_token) == sizeof(task->xnu_task.sec_token), "security token size");
	_Static_assert(sizeof(output->audit_token) == sizeof(task->xnu_task.audit_token), "audit token size");
	output->ids = task->credentials;
	memcpy(output->security_token, task->xnu_task.sec_token.val, sizeof(output->security_token));
	memcpy(output->audit_token, task->xnu_task.audit_token.val, sizeof(output->audit_token));
	*tainted = task->credentials_tainted;
}

void dtape_task_install_fork_credentials_locked(dtape_task_t* task,
	const dtape_fork_credentials_t* captured, bool tainted) {
	task->credentials = captured->ids;
	task->credentials_tainted = tainted;
	memcpy(task->xnu_task.sec_token.val, captured->security_token, sizeof(captured->security_token));
	memcpy(task->xnu_task.audit_token.val, captured->audit_token, sizeof(captured->audit_token));
	task->xnu_task.audit_token.val[5] = task->saved_pid;
}
