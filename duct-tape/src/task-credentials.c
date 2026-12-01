#include <darlingserver/duct-tape/credentials.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/mach_sq.h>

void dtape_task_initialize_credentials(dtape_task_t* task, dtape_task_t* parent) {
	// The new task is not published yet. Inherit one coherent parent snapshot,
	// including audit fields that do not represent the real or effective IDs.
	if (parent) {
		task_lock(&parent->xnu_task);
		task->credentials = parent->credentials;
		task->xnu_task.sec_token = parent->xnu_task.sec_token;
		task->xnu_task.audit_token = parent->xnu_task.audit_token;
		task_unlock(&parent->xnu_task);
	} else {
		task->credentials = (dtape_credentials_t){0};
		task->xnu_task.sec_token = KERNEL_SECURITY_TOKEN;
		task->xnu_task.audit_token = KERNEL_AUDIT_TOKEN;
	}
	task->xnu_task.audit_token.val[5] = task->saved_pid;
}

void dtape_task_get_credentials(dtape_task_t* task, dtape_credentials_t* credentials) {
	task_lock(&task->xnu_task);
	*credentials = task->credentials;
	task_unlock(&task->xnu_task);
}

void dtape_task_credentials_on_exec(dtape_task_t* task) {
	// execve preserves real IDs and records the resulting effective IDs as saved
	// IDs: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/execve.2.html
	task_lock(&task->xnu_task);
	task->credentials.saved_uid = task->credentials.effective_uid;
	task->credentials.saved_gid = task->credentials.effective_gid;
	task_unlock(&task->xnu_task);
}

void dtape_task_uidgid(dtape_task_t* task, int new_uid, int new_gid, int* old_uid, int* old_gid) {
	task_lock(&task->xnu_task);
	if (old_uid) {
		*old_uid = task->credentials.effective_uid;
	}
	if (old_gid) {
		*old_gid = task->credentials.effective_gid;
	}
	// Preserve the legacy RPC's collapsed identity and permissive policy until
	// clients use separate credential operations. -1 alone means unchanged;
	// other negative values carry valid unsigned IDs, including nobody (-2).
	if (new_uid != -1) {
		task->credentials.real_uid = (uint32_t)new_uid;
		task->credentials.effective_uid = (uint32_t)new_uid;
		task->credentials.saved_uid = (uint32_t)new_uid;
		task->xnu_task.audit_token.val[1] = (uint32_t)new_uid;
	}
	if (new_gid != -1) {
		task->credentials.real_gid = (uint32_t)new_gid;
		task->credentials.effective_gid = (uint32_t)new_gid;
		task->credentials.saved_gid = (uint32_t)new_gid;
		task->xnu_task.audit_token.val[2] = (uint32_t)new_gid;
	}
	// Keep the legacy security token and real-ID audit fields unchanged here.
	// Aligning those views also changes Mach authorization and belongs with
	// the coordinated activation of separate credential operations.
	task_unlock(&task->xnu_task);

	if (new_uid != -1 || new_gid != -1) {
		dtape_sq_task_tokens_changed(task);
	}
}
