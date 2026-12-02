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
