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

#ifdef __cplusplus
}
#endif

#endif
