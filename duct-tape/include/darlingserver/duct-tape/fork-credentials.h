#ifndef _DARLINGSERVER_DUCT_TAPE_FORK_CREDENTIALS_H_
#define _DARLINGSERVER_DUCT_TAPE_FORK_CREDENTIALS_H_

#include <darlingserver/duct-tape/credentials.h>

#ifdef __cplusplus
extern "C" {
#endif

// Server-only values, never accepted as a client-supplied credential tuple.
typedef struct dtape_fork_credentials {
	dtape_credentials_t ids;
	uint32_t security_token[2];
	uint32_t audit_token[8];
} dtape_fork_credentials_t;

// The caller holds the task credential lock. This copy does not acquire a lock
// or suspend; Process can freeze groups while copying the same task's IDs,
// tokens and stored sticky taint. Both output pointers are required.
void dtape_task_copy_fork_credentials_locked(dtape_task_t* task, dtape_fork_credentials_t* output, bool* tainted);

// Server-only initialization of an unpublished child from that exact captured
// snapshot. The caller holds the child's credential lock and freezes its task
// selection and supplementary groups. This does not allocate, wait, publish
// tokens, reset taint or resample the parent. Only the child-specific audit PID
// is derived from the receiving task; no guest request supplies these values.
void dtape_task_install_fork_credentials_locked(dtape_task_t* task,
	const dtape_fork_credentials_t* captured, bool tainted);

#ifdef __cplusplus
}
#endif

#endif
