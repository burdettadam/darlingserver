// Host stand-in for the task container. The credentials type and implementation are real.
#pragma once
#include <pthread.h>
#include <errno.h>
#include <stdlib.h>
#include <stddef.h>
#include <darlingserver/duct-tape/credentials.h>

typedef struct { uint32_t val[2]; } security_token_t;
typedef struct { uint32_t val[8]; } audit_token_t;
extern const security_token_t KERNEL_SECURITY_TOKEN;
extern const audit_token_t KERNEL_AUDIT_TOKEN;

struct task {
	pthread_mutex_t lock;
	security_token_t sec_token;
	audit_token_t audit_token;
	void (*before_lock)(void*);
	void* before_lock_context;
	void (*after_unlock)(void*);
	void* after_unlock_context;
};
typedef struct task* task_t;

struct dtape_task {
	uint32_t saved_pid;
	dtape_credentials_t credentials;
	bool credentials_tainted;
	bool restricted_observers;
	struct task xnu_task;
	unsigned int notifications;
	unsigned int references;
};

static inline bool lck_mtx_try_lock(pthread_mutex_t* lock) {
	int result = pthread_mutex_trylock(lock);
	if (result != 0 && result != EBUSY) abort();
	return result == 0;
}

static inline void task_lock(struct task* task) {
	if (task->before_lock) task->before_lock(task->before_lock_context);
	if (pthread_mutex_lock(&task->lock) != 0) abort();
}

static inline void task_unlock(struct task* task) {
	if (pthread_mutex_unlock(&task->lock) != 0) abort();
	if (task->after_unlock) task->after_unlock(task->after_unlock_context);
}

static inline dtape_task_t* dtape_task_for_xnu_task(task_t task) {
	return (dtape_task_t*)((char*)task - offsetof(dtape_task_t, xnu_task));
}

#ifdef __cplusplus
extern "C" {
#endif
void dtape_task_initialize_credentials(dtape_task_t* task, dtape_task_t* parent);
void dtape_task_initialize_guest_ids(dtape_task_t* task, const dtape_credentials_t* ids);
void dtape_task_initialize_kernel_credentials(dtape_task_t* task);
void dtape_task_copy_tokens(task_t task, security_token_t* security, audit_token_t* audit);
uint32_t dtape_task_effective_uid(task_t task);
#ifdef __cplusplus
}
#endif
