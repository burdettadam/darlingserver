// Host container for the actual task creation and credential functions. Native
// IPC/VM objects are represented only by the fields those functions access.
#pragma once
#include <errno.h>
#include <pthread.h>
#include <stddef.h>
#include <stdlib.h>
#include <sys/queue.h>
#include <sys/time.h>
#include <sys/types.h>
#include <darlingserver/duct-tape/credentials.h>

typedef enum {
	dserver_rpc_architecture_invalid,
	dserver_rpc_architecture_i386,
	dserver_rpc_architecture_x86_64,
	dserver_rpc_architecture_arm32,
	dserver_rpc_architecture_arm64,
} dserver_rpc_architecture_t;
typedef struct { uint32_t val[2]; } security_token_t;
typedef struct { uint32_t val[8]; } audit_token_t;
extern const security_token_t KERNEL_SECURITY_TOKEN;
extern const audit_token_t KERNEL_AUDIT_TOKEN;

// Native proc/ledger fields used by the production constructor. The fixture
// observes identity and initialization; it does not replace native BSD services.
typedef struct { unsigned int locked; } dtape_mutex_t;
struct proc {
	pid_t p_pid, p_pgrpid, p_ppid;
	int p_idversion;
	uint64_t p_uniqueid, p_puniqueid;
	uint32_t p_csflags, p_flag;
	struct timeval p_start;
};
typedef void* ledger_template_t;
struct _task_ledger_indices {
	int cpu_time_billed_to_me, cpu_time_billed_to_others;
	int energy_billed_to_me, energy_billed_to_others;
};
typedef void* vm_map_copy_t;
typedef long clock_sec_t;
typedef long clock_usec_t;
struct fixture_map { uint64_t max_offset; };
typedef struct fixture_ipc_port { unsigned send_rights; } *ipc_port_t;
#define IP_NULL NULL
#define IP_VALID(port) ((port) != IP_NULL)
#define FIRST_EXCEPTION 1
#define EXC_TYPES_COUNT 4
#define FALSE false
struct fixture_exception_action {
	ipc_port_t port;
	int behavior, flavor;
	bool privileged;
};
struct task {
	pthread_mutex_t lock;
	unsigned int ref_count, threads, semaphore_list;
	bool active, addr64, data64, ipc_initialized, ipc_enabled;
	struct fixture_map* map;
	void* task_imp_base;
	struct proc* bsd_info;
	void* ledger;
	security_token_t sec_token;
	audit_token_t audit_token;
	// Snapshots taken by the IPC-enable stand-in expose initialization order.
	struct fixture_exception_action exc_actions[EXC_TYPES_COUNT];
	unsigned enabled_exception_rights;
	security_token_t enabled_security;
	audit_token_t enabled_audit;
};
typedef struct task* task_t;

struct dtape_task {
	void* context;
	uint32_t saved_pid;
	dserver_rpc_architecture_t architecture;
	bool has_sigexc;
	unsigned int sigexc_stop_lock, debug_state_lock;
	unsigned int sigexc_stops;
	int sigexc_stop_signal;
	bool sigexc_stop_unreported, debug_state_set;
	uint64_t debug_state[8];
	struct proc* bsd_proc;
	_Atomic int category_role;
	void* sq_region;
	uint64_t dyld_info_addr, dyld_info_length;
	dtape_mutex_t dyld_info_lock;
	unsigned int dyld_info_condvar;
	struct { dtape_eternal_id_t eid; } p_ident;
	dtape_credentials_t credentials;
	bool credentials_tainted;
	// Immutable from construction, including while credential publication is pending.
	bool restricted_observers;
	uint64_t guard_violations_logged;
	bool lost_receive_logged;
	struct task xnu_task;
	unsigned int notifications;
};

static inline bool lck_mtx_try_lock(pthread_mutex_t* lock) {
	int result = pthread_mutex_trylock(lock);
	if (result != 0 && result != EBUSY) abort();
	return result == 0;
}
static inline void task_lock(task_t task) {
	if (pthread_mutex_lock(&task->lock) != 0) abort();
}
static inline void task_unlock(task_t task) {
	if (pthread_mutex_unlock(&task->lock) != 0) abort();
}
static inline dtape_task_t* dtape_task_for_xnu_task(task_t task) {
	if (!task) return NULL;
	return (dtape_task_t*)((char*)task - offsetof(dtape_task_t, xnu_task));
}

void dtape_task_initialize_credentials(dtape_task_t* task, dtape_task_t* parent);
void dtape_task_initialize_guest_ids(dtape_task_t* task, const dtape_credentials_t* ids);
void dtape_task_initialize_kernel_credentials(dtape_task_t* task);
void dtape_task_copy_tokens(task_t task, security_token_t* security, audit_token_t* audit);
uint32_t dtape_task_effective_uid(task_t task);
