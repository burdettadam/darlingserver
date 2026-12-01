// Host stand-in for the task container. The credentials type and implementation are real.
#pragma once
#include <pthread.h>
#include <stdlib.h>
#include <darlingserver/duct-tape/credentials.h>

typedef struct { uint32_t val[2]; } security_token_t;
typedef struct { uint32_t val[8]; } audit_token_t;
extern const security_token_t KERNEL_SECURITY_TOKEN;
extern const audit_token_t KERNEL_AUDIT_TOKEN;

struct task {
	pthread_mutex_t lock;
	security_token_t sec_token;
	audit_token_t audit_token;
};

struct dtape_task {
	uint32_t saved_pid;
	dtape_credentials_t credentials;
	struct task xnu_task;
	unsigned int notifications;
};

static inline void task_lock(struct task* task) {
	if (pthread_mutex_lock(&task->lock) != 0) abort();
}

static inline void task_unlock(struct task* task) {
	if (pthread_mutex_unlock(&task->lock) != 0) abort();
}

void dtape_task_initialize_credentials(dtape_task_t* task, dtape_task_t* parent);
