#ifndef _DARLINGSERVER_DUCT_TAPE_CREDENTIALS_H_
#define _DARLINGSERVER_DUCT_TAPE_CREDENTIALS_H_

#include <darlingserver/duct-tape/types.h>

#ifdef __cplusplus
extern "C" {
#endif

// Process credentials are guest IDs. They never change the server's Linux credentials.
typedef struct dtape_credentials {
	uint32_t real_uid;
	uint32_t effective_uid;
	uint32_t saved_uid;
	uint32_t real_gid;
	uint32_t effective_gid;
	uint32_t saved_gid;
} dtape_credentials_t;

// Compare only the six numeric guest IDs, not padding, tokens, groups or history.
// Callers compare those other parts of the credential state separately.
static inline bool dtape_credentials_equal(const dtape_credentials_t* left, const dtape_credentials_t* right) {
	return left->real_uid == right->real_uid && left->effective_uid == right->effective_uid &&
		left->saved_uid == right->saved_uid && left->real_gid == right->real_gid &&
		left->effective_gid == right->effective_gid && left->saved_gid == right->saved_gid;
}

// Internal collapsed-ID interface; guest legacy RPC writes are rejected.
// Returns previous effective IDs and projects mutations into coherent tokens.
// -1 leaves that tuple unchanged; every other bit pattern, including -2, is an ID.
void dtape_task_uidgid(dtape_task_t* task, int new_uid, int new_gid, int* old_uid, int* old_gid);

// Copies all six IDs under the task lock. The caller holds a reference to task.
void dtape_task_get_credentials(dtape_task_t* task, dtape_credentials_t* credentials);

// Known credential-change taint, read under the task lock. The caller retains
// task. The current exec path preserves this bit until trusted exec provenance
// can establish a clean reset; this is not a complete guest issetugid interface.
// Acquiring the task lock may suspend; do not hold native server locks here.
bool dtape_task_is_tainted(dtape_task_t* task);

// Same stored state with no locking or suspension. The caller retains task and
// holds its credential lock; Process also holds its lock to freeze task selection.
bool dtape_task_is_tainted_locked(dtape_task_t* task);

// Internal status values are independent of the host and guest errno namespaces.
typedef enum dtape_credential_status {
	dtape_credential_success,
	dtape_credential_invalid,
	dtape_credential_denied,
	dtape_credential_unsupported,
} dtape_credential_status_t;

// Validate and apply a dserver_credential_operation under the task lock. Always
// return the resulting six-ID snapshot, including the unchanged state on error.
// The caller holds a task reference; credentials must be a valid output pointer.
dtape_credential_status_t dtape_task_credentials(dtape_task_t* task, uint32_t operation,
	uint32_t first, uint32_t second, dtape_credentials_t* credentials);

// Coordinate a current-task operation with the server's Process lock. Try never
// suspends; on success it holds the same task lock used by all credential writers.
// Wait may suspend and must be called with no native server lock held. The caller
// retains task throughout and retries current-task selection after waiting.
bool dtape_task_try_lock_credentials(dtape_task_t* task);
void dtape_task_unlock_credentials(dtape_task_t* task);
void dtape_task_wait_for_credentials(dtape_task_t* task);

// Apply the same validated operation while the caller holds the credential lock.
// Publish a changed token view only after releasing both task and Process locks.
dtape_credential_status_t dtape_task_credentials_locked(dtape_task_t* task, uint32_t operation,
	uint32_t first, uint32_t second, dtape_credentials_t* credentials, bool* publish);
void dtape_task_publish_credentials(dtape_task_t* task);

// Internal executable policy, selected only from an authority-issued image.
// Ordinary execution refuses set-ID mode bits; it never ignores them. The
// trusted set-ID policy is reserved for a complete loader/identity contract,
// not a guest credential operation or a property of a caller-supplied FD.
// Keep the full C storage range representable in C++ so admission can
// reject unknown policy values before any credential transition.
typedef enum dtape_exec_credential_policy
#ifdef __cplusplus
	: uint32_t
#endif
{
	dtape_exec_credential_policy_ordinary,
	dtape_exec_credential_policy_trusted_set_id,
} dtape_exec_credential_policy_t;
#ifndef __cplusplus
_Static_assert(sizeof(dtape_exec_credential_policy_t) == sizeof(uint32_t), "exec policy ABI");
#endif

// Shared by image admission, planning and the locked commit. These checks
// establish only internal consistency, never authority to activate a plan.
static inline bool dtape_exec_baseline_valid(const dtape_credentials_t* ids) {
	const uint32_t reserved = (uint32_t)-1;
	return ids->real_uid != reserved && ids->effective_uid != reserved && ids->saved_uid != reserved &&
		ids->real_gid != reserved && ids->effective_gid != reserved && ids->saved_gid != reserved;
}

static inline bool dtape_exec_fields_valid(uint32_t uid, uint32_t gid, uint32_t mode) {
	return uid != (uint32_t)-1 && gid != (uint32_t)-1 && !(mode & ~07777u);
}

static inline bool dtape_exec_policy_matches_mode(dtape_exec_credential_policy_t policy, uint32_t mode) {
	if (policy == dtape_exec_credential_policy_ordinary) return !(mode & 06000u);
	return policy == dtape_exec_credential_policy_trusted_set_id && (mode & 06000u);
}

// Retain this value beside the exact executable source that supplied the
// installation metadata. It is neither a wire format nor execution authority
// by itself. The baseline prevents applying a plan to a different credential
// state, including after a replacement task inherits the predecessor's IDs.
typedef struct dtape_exec_credential_plan {
	dtape_credentials_t before;
	uint32_t executable_uid;
	uint32_t executable_gid;
	uint32_t executable_mode;
	dtape_exec_credential_policy_t policy;
	bool before_tainted;
} dtape_exec_credential_plan_t;

// Compare the captured credential state consistently at admission, startup
// and completion. Numeric equality alone does not establish matching history.
// Groups, image identity, liveness and authority remain separate checks.
static inline bool dtape_exec_baseline_matches(const dtape_exec_credential_plan_t* plan,
	const dtape_credentials_t* current, bool current_tainted) {
	return dtape_credentials_equal(&plan->before, current) &&
		plan->before_tainted == current_tainted;
}

// Snapshot a plan without changing the task. UID/GID and permission bits must
// come from the retained executable's trusted guest installation metadata.
// Both operations require the caller to retain task and hold its credential
// lock; neither allocates, waits, publishes tokens or changes native IDs/groups.
// Invalid metadata/policy leaves plan unchanged and returns false.
bool dtape_task_plan_exec_credentials_locked(dtape_task_t* task, uint32_t uid,
	uint32_t gid, uint32_t mode, dtape_exec_credential_policy_t policy,
	dtape_exec_credential_plan_t* plan);

// Apply only after successful image/loader completion with the source binding
// still retained. A changed six-ID/taint baseline or invalid plan returns false
// without changing task state. Real IDs and supplementary groups are preserved;
// resulting effective IDs become saved IDs. Ordinary exec keeps known taint;
// an executable effective-ID change adds taint. No clean-exec reset is inferred.
// publish is set false on failure; publish changed tokens after releasing task
// and Process locks, using dtape_task_publish_credentials().
bool dtape_task_apply_exec_credentials_locked(dtape_task_t* task,
	const dtape_exec_credential_plan_t* plan, bool* publish);

// Call only after a guest exec has succeeded and any set-ID transition is complete.
// Failed exec attempts leave the saved IDs unchanged.
void dtape_task_credentials_on_exec(dtape_task_t* task);
// The caller already holds the credential lock. Used when completing the
// current published task with Process selection held stable.
void dtape_task_credentials_on_exec_locked(dtape_task_t* task);

#ifdef __cplusplus
}
#endif

#endif // _DARLINGSERVER_DUCT_TAPE_CREDENTIALS_H_
