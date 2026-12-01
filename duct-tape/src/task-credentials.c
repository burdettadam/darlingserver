#include <darlingserver/duct-tape/credentials.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/mach_sq.h>
#include <darlingserver/rpc-supplement.h>

static bool credentials_differ(const dtape_credentials_t* before, const dtape_credentials_t* after) {
	return before->real_uid != after->real_uid || before->effective_uid != after->effective_uid ||
		before->saved_uid != after->saved_uid || before->real_gid != after->real_gid ||
		before->effective_gid != after->effective_gid || before->saved_gid != after->saved_gid;
}

dtape_credential_status_t dtape_task_credentials_locked(dtape_task_t* task, uint32_t operation,
	uint32_t first, uint32_t second, dtape_credentials_t* credentials, bool* publish) {
	dtape_credential_status_t status = dtape_credential_success;
	*publish = false;
	dtape_credentials_t next = task->credentials;

	if (operation == dserver_credential_get) {
		if (first != 0 || second != 0) status = dtape_credential_invalid;
	} else if (operation == dserver_credential_setreuid || operation == dserver_credential_setregid) {
		// Reserved until the Darwin saved-ID contract is established; see the
		// public-documentation gap in tests/credential-operations.md.
		status = dtape_credential_unsupported;
	} else if (operation < dserver_credential_setuid || operation > dserver_credential_setegid ||
		first == UINT32_MAX || second != 0) {
		status = dtape_credential_invalid;
	} else {
		bool group = operation == dserver_credential_setgid || operation == dserver_credential_setegid;
		bool effective_only = operation == dserver_credential_seteuid || operation == dserver_credential_setegid;
		bool privileged = next.effective_uid == 0;
		uint32_t* real = group ? &next.real_gid : &next.real_uid;
		uint32_t* effective = group ? &next.effective_gid : &next.effective_uid;
		uint32_t* saved = group ? &next.saved_gid : &next.saved_uid;

		// Apple's public setuid(2) contract permits committing the current
		// effective ID as well as a privileged transition. Effective-only calls
		// preserve real and saved IDs, allowing a temporary drop and restoration.
		if (!effective_only && (privileged || first == *effective)) {
			*real = *effective = *saved = first;
		} else if (privileged || first == *real || first == *effective || first == *saved) {
			*effective = first;
		} else {
			status = dtape_credential_denied;
		}

		if (status == dtape_credential_success) {
			// Apple's public issetugid(2) contract makes any real/effective/saved
			// ID change sticky until a qualifying exec. A no-op is not a change.
			// https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/issetugid.2.html
			task->credentials_tainted |= credentials_differ(&task->credentials, &next);
			*publish = task->xnu_task.sec_token.val[0] != next.effective_uid ||
				task->xnu_task.sec_token.val[1] != next.effective_gid ||
				task->xnu_task.audit_token.val[1] != next.effective_uid ||
				task->xnu_task.audit_token.val[2] != next.effective_gid ||
				task->xnu_task.audit_token.val[3] != next.real_uid ||
				task->xnu_task.audit_token.val[4] != next.real_gid;
			task->credentials = next;
			task->xnu_task.sec_token.val[0] = next.effective_uid;
			task->xnu_task.sec_token.val[1] = next.effective_gid;
			task->xnu_task.audit_token.val[1] = next.effective_uid;
			task->xnu_task.audit_token.val[2] = next.effective_gid;
			task->xnu_task.audit_token.val[3] = next.real_uid;
			task->xnu_task.audit_token.val[4] = next.real_gid;
		}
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

void dtape_task_credentials_on_exec(dtape_task_t* task) {
	// execve preserves real IDs and records the resulting effective IDs as saved
	// IDs: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/execve.2.html
	task_lock(&task->xnu_task);
	task->credentials.saved_uid = task->credentials.effective_uid;
	task->credentials.saved_gid = task->credentials.effective_gid;
	// Preserve known taint. This caller has no trusted set-ID/clean-exec
	// provenance, so equal IDs alone cannot establish the documented reset.
	// TODO: apply the clean-exec reset with authoritative exec policy.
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
	task->credentials_tainted |= credentials_differ(&previous, &task->credentials);
	// Keep the legacy security token and real-ID audit fields unchanged here.
	// Aligning those views also changes Mach authorization and belongs with
	// the coordinated activation of separate credential operations.
	task_unlock(&task->xnu_task);

	if (new_uid != -1 || new_gid != -1) {
		dtape_sq_task_tokens_changed(task);
	}
}
