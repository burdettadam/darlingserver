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

// Legacy collapsed-ID interface. Returns the previous effective IDs. -1 leaves
// that tuple unchanged; every other bit pattern, including -2, is an ID.
void dtape_task_uidgid(dtape_task_t* task, int new_uid, int new_gid, int* old_uid, int* old_gid);

// Copies all six IDs under the task lock. The caller holds a reference to task.
void dtape_task_get_credentials(dtape_task_t* task, dtape_credentials_t* credentials);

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

// Call only after a guest exec has succeeded and any set-ID transition is complete.
// Failed exec attempts leave the saved IDs unchanged.
void dtape_task_credentials_on_exec(dtape_task_t* task);

#ifdef __cplusplus
}
#endif

#endif // _DARLINGSERVER_DUCT_TAPE_CREDENTIALS_H_
