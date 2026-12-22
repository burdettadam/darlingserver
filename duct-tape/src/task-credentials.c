#include <darlingserver/duct-tape/credentials.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/mach_sq.h>
#include <darlingserver/rpc-supplement.h>

// The caller holds the credential lock, or is initializing an unpublished task.
// Keep non-identity audit fields intact; they are not derived from the six IDs.
static bool update_token_ids(dtape_task_t* task) {
	const dtape_credentials_t* ids = &task->credentials;
	bool changed = task->xnu_task.sec_token.val[0] != ids->effective_uid ||
		task->xnu_task.sec_token.val[1] != ids->effective_gid ||
		task->xnu_task.audit_token.val[1] != ids->effective_uid ||
		task->xnu_task.audit_token.val[2] != ids->effective_gid ||
		task->xnu_task.audit_token.val[3] != ids->real_uid ||
		task->xnu_task.audit_token.val[4] != ids->real_gid;
	task->xnu_task.sec_token.val[0] = ids->effective_uid;
	task->xnu_task.sec_token.val[1] = ids->effective_gid;
	task->xnu_task.audit_token.val[1] = ids->effective_uid;
	task->xnu_task.audit_token.val[2] = ids->effective_gid;
	task->xnu_task.audit_token.val[3] = ids->real_uid;
	task->xnu_task.audit_token.val[4] = ids->real_gid;
	return changed;
}

#include "credential-transition.h"

dtape_credential_status_t dtape_task_credentials_locked(dtape_task_t* task, uint32_t operation,
	uint32_t first, uint32_t second, dtape_credentials_t* credentials, bool* publish) {
	*publish = false;
	dtape_credentials_t next;
	dtape_credential_status_t status = dtape_credential_transition(
		&task->credentials, operation, first, second, &next);
	if (status == dtape_credential_success && operation != dserver_credential_get) {
		// Apple's public issetugid(2) contract makes any real/effective/saved
		// ID change sticky until a qualifying exec. A no-op is not a change.
		// https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/issetugid.2.html
		task->credentials_tainted |= !dtape_credentials_equal(&task->credentials, &next);
		task->credentials = next;
		*publish = update_token_ids(task);
	}

	*credentials = task->credentials;
	return status;
}

bool dtape_task_try_lock_credentials(dtape_task_t* task) {
	return lck_mtx_try_lock(&task->xnu_task.lock);
}

void dtape_task_unlock_credentials(dtape_task_t* task) {
	task_unlock(&task->xnu_task);
}

void dtape_task_wait_for_credentials(dtape_task_t* task) {
	task_lock(&task->xnu_task);
	task_unlock(&task->xnu_task);
}

void dtape_task_publish_credentials(dtape_task_t* task) {
	dtape_sq_task_tokens_changed(task);
}

dtape_credential_status_t dtape_task_credentials(dtape_task_t* task, uint32_t operation,
	uint32_t first, uint32_t second, dtape_credentials_t* credentials) {
	bool publish;
	task_lock(&task->xnu_task);
	dtape_credential_status_t status = dtape_task_credentials_locked(task, operation, first, second, credentials, &publish);
	task_unlock(&task->xnu_task);
	if (publish) dtape_task_publish_credentials(task);
	return status;
}

void dtape_task_initialize_credentials(dtape_task_t* task, dtape_task_t* parent) {
	// The new task is not published yet. Inherit one coherent parent snapshot,
	// including audit fields that do not represent the real or effective IDs.
	if (parent) {
		task_lock(&parent->xnu_task);
		task->credentials = parent->credentials;
		task->credentials_tainted = parent->credentials_tainted;
		task->xnu_task.sec_token = parent->xnu_task.sec_token;
		task->xnu_task.audit_token = parent->xnu_task.audit_token;
		task_unlock(&parent->xnu_task);
	} else {
		task->credentials = (dtape_credentials_t){0};
		task->credentials_tainted = false;
		task->xnu_task.sec_token = KERNEL_SECURITY_TOKEN;
		task->xnu_task.audit_token = KERNEL_AUDIT_TOKEN;
	}
	// This entry point always initializes a guest, including a parentless root
	// task or a child copied from the kernel. Neither PID nor parent selects role.
	update_token_ids(task);
	task->xnu_task.audit_token.val[5] = task->saved_pid;
}

void dtape_task_initialize_kernel_credentials(dtape_task_t* task) {
	// Only the server's explicit kernel-construction path calls this initializer.
	task->credentials = (dtape_credentials_t){0};
	task->credentials_tainted = false;
	task->xnu_task.sec_token = KERNEL_SECURITY_TOKEN;
	task->xnu_task.audit_token = KERNEL_AUDIT_TOKEN;
	task->xnu_task.audit_token.val[5] = task->saved_pid;
}

void dtape_task_get_credentials(dtape_task_t* task, dtape_credentials_t* credentials) {
	task_lock(&task->xnu_task);
	*credentials = task->credentials;
	task_unlock(&task->xnu_task);
}

void dtape_task_copy_tokens(task_t task, security_token_t* security, audit_token_t* audit) {
	task_lock(task);
	if (security) *security = task->sec_token;
	if (audit) *audit = task->audit_token;
	task_unlock(task);
}

uint32_t dtape_task_effective_uid(task_t task) {
	task_lock(task);
	uint32_t uid = dtape_task_for_xnu_task(task)->credentials.effective_uid;
	task_unlock(task);
	return uid;
}

bool dtape_task_is_tainted_locked(dtape_task_t* task) {
	return task->credentials_tainted;
}

bool dtape_task_is_tainted(dtape_task_t* task) {
	task_lock(&task->xnu_task);
	bool tainted = dtape_task_is_tainted_locked(task);
	task_unlock(&task->xnu_task);
	return tainted;
}

static bool exec_metadata_valid(uint32_t uid, uint32_t gid, uint32_t mode,
	dtape_exec_credential_policy_t policy) {
	if (uid == UINT32_MAX || gid == UINT32_MAX || (mode & ~07777u)) return false;
	if (policy == dtape_exec_credential_policy_ordinary) return !(mode & 06000u);
	return policy == dtape_exec_credential_policy_trusted_set_id;
}

bool dtape_task_plan_exec_credentials_locked(dtape_task_t* task, uint32_t uid,
	uint32_t gid, uint32_t mode, dtape_exec_credential_policy_t policy,
	dtape_exec_credential_plan_t* plan) {
	if (!task || !plan || !exec_metadata_valid(uid, gid, mode, policy)) return false;
	const dtape_exec_credential_plan_t candidate = {
		.before = task->credentials,
		.executable_uid = uid,
		.executable_gid = gid,
		.executable_mode = mode,
		.policy = policy,
		.before_tainted = task->credentials_tainted,
	};
	*plan = candidate;
	return true;
}

bool dtape_task_apply_exec_credentials_locked(dtape_task_t* task,
	const dtape_exec_credential_plan_t* plan, bool* publish) {
	if (publish) *publish = false;
	if (!task || !plan || !publish || !exec_metadata_valid(plan->executable_uid,
		plan->executable_gid, plan->executable_mode, plan->policy)) return false;
	if (!dtape_credentials_equal(&task->credentials, &plan->before) ||
		task->credentials_tainted != plan->before_tainted) return false;

	dtape_credentials_t next = task->credentials;
	if (plan->executable_mode & 04000u) next.effective_uid = plan->executable_uid;
	if (plan->executable_mode & 02000u) next.effective_gid = plan->executable_gid;
	// Executable mode processing changes effective IDs only, then records
	// them as saved IDs. Real IDs and Process-owned groups remain unchanged.
	// https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/execve.2.html
	record_exec_saved_ids(&next);
	// Keep ordinary exec's established sticky-taint behavior. A trusted
	// executable identity change taints the new image; a reset needs a
	// separately established clean-exec policy, never merely equal IDs.
	task->credentials_tainted |= next.effective_uid != task->credentials.effective_uid ||
		next.effective_gid != task->credentials.effective_gid;
	task->credentials = next;
	*publish = update_token_ids(task);
	return true;
}

void dtape_task_credentials_on_exec_locked(dtape_task_t* task) {
	// execve preserves real IDs and records the resulting effective IDs as saved
	// IDs: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/execve.2.html
	record_exec_saved_ids(&task->credentials);
	// Preserve known taint. This caller has no trusted set-ID/clean-exec
	// provenance, so equal IDs alone cannot establish the documented reset.
	// TODO: apply the clean-exec reset with authoritative exec policy.
}

void dtape_task_credentials_on_exec(dtape_task_t* task) {
	task_lock(&task->xnu_task);
	dtape_task_credentials_on_exec_locked(task);
	task_unlock(&task->xnu_task);
}

void dtape_task_uidgid(dtape_task_t* task, int new_uid, int new_gid, int* old_uid, int* old_gid) {
	task_lock(&task->xnu_task);
	dtape_credentials_t previous = task->credentials;
	if (old_uid) {
		*old_uid = task->credentials.effective_uid;
	}
	if (old_gid) {
		*old_gid = task->credentials.effective_gid;
	}
	// This internal helper retains collapsed IDs and previous-value returns.
	// Guest legacy RPC writes remain rejected. -1 alone means unchanged; other
	// negative values carry valid unsigned IDs, including nobody (-2).
	if (new_uid != -1) {
		task->credentials.real_uid = (uint32_t)new_uid;
		task->credentials.effective_uid = (uint32_t)new_uid;
		task->credentials.saved_uid = (uint32_t)new_uid;
	}
	if (new_gid != -1) {
		task->credentials.real_gid = (uint32_t)new_gid;
		task->credentials.effective_gid = (uint32_t)new_gid;
		task->credentials.saved_gid = (uint32_t)new_gid;
	}
	task->credentials_tainted |= !dtape_credentials_equal(&previous, &task->credentials);
	if (new_uid != -1 || new_gid != -1) {
		update_token_ids(task);
	}
	task_unlock(&task->xnu_task);

	if (new_uid != -1 || new_gid != -1) {
		dtape_sq_task_tokens_changed(task);
	}
}
