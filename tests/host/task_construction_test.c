// Execute task.c's actual creation/attachment functions and task-credentials.c.
// Native IPC, VM, scheduler and reference objects are host stand-ins; see
// tests/task-construction.md for the exact boundary and negative control.
#include "guest-credential-fixture.h"
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

const security_token_t KERNEL_SECURITY_TOKEN = {{0, 1}};
const audit_token_t KERNEL_AUDIT_TOKEN = {{0}};
static int failures, checks;
#define CHECK(condition, message) do { \
	int passed = !!(condition); ++checks; \
	printf("%s %s\n", passed ? "PASS" : "FAIL", message); \
	if (!passed) ++failures; \
} while (0)

static dtape_task_t* allocations[32];
static size_t allocation_count;
static void* native_allocations[32];
static size_t native_allocation_count;
static bool fail_next_allocation;
static unsigned int reference_acquisitions;
static jmp_buf* panic_target;
static char panic_message[160];

static _Noreturn void panic(const char* format, ...) {
	va_list args;
	va_start(args, format);
	vsnprintf(panic_message, sizeof(panic_message), format, args);
	va_end(args);
	if (panic_target) longjmp(*panic_target, 1);
	abort();
}

static void* task_allocation(size_t size) {
	if (fail_next_allocation) { fail_next_allocation = false; return NULL; }
	if (size != sizeof(dtape_task_t)) {
		if (native_allocation_count == 32) abort();
		void* allocation = malloc(size);
		if (!allocation) abort();
		native_allocations[native_allocation_count++] = allocation;
		return allocation;
	}
	if (allocation_count == 32) abort();
	dtape_task_t* task = malloc(size);
	if (!task) abort();
	memset(task, 0xa5, size);
	task->notifications = 0;
	allocations[allocation_count++] = task;
	return task;
}

static void construction_free(void* allocation) {
	for (size_t i = 0; i < allocation_count; ++i) if (allocations[i] == allocation) allocations[i] = NULL;
	for (size_t i = 0; i < native_allocation_count; ++i) if (native_allocations[i] == allocation) native_allocations[i] = NULL;
	free(allocation);
}

static void fixture_mutex_init(pthread_mutex_t* mutex) {
	pthread_mutexattr_t attr;
	if (pthread_mutexattr_init(&attr) != 0 ||
		pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK) != 0 ||
		pthread_mutex_init(mutex, &attr) != 0) abort();
	pthread_mutexattr_destroy(&attr);
}
static void dtape_mutex_init(dtape_mutex_t* mutex) { mutex->locked = 0; }
static void dtape_mutex_lock(dtape_mutex_t* mutex) { if (mutex->locked) abort(); mutex->locked = 1; }
static void dtape_mutex_unlock(dtape_mutex_t* mutex) { if (!mutex->locked) abort(); mutex->locked = 0; }
static void dtape_condvar_init(unsigned int* condition) { *condition = 0; }
static void libsimple_lock_init(unsigned int* lock) { *lock = 0; }
static void clock_get_system_microtime(clock_sec_t* seconds, clock_usec_t* microseconds) {
	struct timeval now; if (gettimeofday(&now, NULL)) abort(); *seconds = now.tv_sec; *microseconds = now.tv_usec;
}
static int ledger_template, ledger;
static ledger_template_t ledger_template_create(const char* name) { (void)name; return &ledger_template; }
static int ledger_entry_add(ledger_template_t template, const char* name, const char* group, const char* units) {
	(void)template; (void)name; (void)group; (void)units; return 0;
}
static void ledger_template_complete(ledger_template_t template) { (void)template; }
static void* ledger_instantiate(ledger_template_t template, unsigned int flags) { (void)template; (void)flags; return &ledger; }
static void ledger_dereference(void* value) { if (value != &ledger) abort(); }
extern task_t kernel_task;
static task_t current_task(void) { return kernel_task; }
#define P_LP64 4
#define LEDGER_CREATE_ACTIVE_ENTRIES 1
#define LEDGER_NULL NULL
static void lck_mtx_init(pthread_mutex_t* mutex, void* group, void* attributes) {
	(void)group; (void)attributes; fixture_mutex_init(mutex);
}
static void lck_mtx_destroy(pthread_mutex_t* mutex, void* group) {
	(void)group;
	if (pthread_mutex_destroy(mutex) != 0) abort();
}
static void os_ref_init(unsigned int* count, void* group) { (void)group; *count = 1; }
static void queue_init(unsigned int* queue) { *queue = 0; }
static struct fixture_map* dtape_vm_map_create(dtape_task_t* task) {
	(void)task;
	struct fixture_map* map = calloc(1, sizeof(*map));
	if (!map) abort();
	return map;
}
static bool dtape_vm_map_inherit_shared_entries(struct fixture_map* child, struct fixture_map* parent) {
	// Fixture maps have no shared entries to copy.
	return child && parent && child != parent;
}
static void dtape_vm_map_destroy(struct fixture_map* map) { free(map); }
static void ipc_task_init(task_t task, task_t parent) {
	task->ipc_initialized = true;
	if (parent) {
		for (int i = FIRST_EXCEPTION; i < EXC_TYPES_COUNT; ++i) {
			task->exc_actions[i] = parent->exc_actions[i];
			if (IP_VALID(task->exc_actions[i].port)) ++task->exc_actions[i].port->send_rights;
		}
	}
}
static void ipc_port_release_send(ipc_port_t port) {
	if (!port || !port->send_rights) abort();
	--port->send_rights;
}
static void task_importance_init_from_parent(task_t task, task_t parent) {
	(void)task; (void)parent;
}
typedef task_t ipc_importance_task_t;
static ipc_importance_task_t ipc_importance_for_task(task_t task, bool donate) {
	(void)donate; task->task_imp_base = task; return task;
}
static void ipc_importance_task_release(ipc_importance_task_t importance) { (void)importance; }
static void task_set_64Bit_addr(task_t task) { task->addr64 = true; }
static void task_set_64Bit_data(task_t task) { task->data64 = true; }
static void ipc_task_enable(task_t task) {
	if (!task->ipc_initialized) abort();
	for (int i = FIRST_EXCEPTION; i < EXC_TYPES_COUNT; ++i) {
		if (IP_VALID(task->exc_actions[i].port)) ++task->enabled_exception_rights;
	}
	task->enabled_security = task->sec_token;
	task->enabled_audit = task->audit_token;
	task->ipc_enabled = true;
}
static void dtape_psynch_task_init(dtape_task_t* task) { (void)task; }
static dtape_eternal_id_t task_eternal_id(void* context) { return context ? 123 : UINT64_MAX; }
static const struct { dtape_eternal_id_t (*task_eternal_id)(void*); } fixture_hooks = {task_eternal_id};
#define dtape_hooks (&fixture_hooks)
#define TASK_UNSPECIFIED 0
#define LCK_GRP_NULL NULL
#define LCK_ATTR_NULL NULL
#define IIT_NULL NULL
#define VM_MAX_ADDRESS UINT32_MAX

// These expose any extra reference the real attachment code might acquire.
void task_reference(task_t task) { ++task->ref_count; ++reference_acquisitions; }
void dtape_task_retain(dtape_task_t* task) { task_reference(&task->xnu_task); }
void dtape_sq_task_tokens_changed(dtape_task_t* task) {
	task_lock(&task->xnu_task);
	++task->notifications;
	task_unlock(&task->xnu_task);
}

dtape_task_t* dtape_task_create(dtape_task_t*, uint32_t, void*, dserver_rpc_architecture_t);
#define malloc task_allocation
#define free construction_free
#include TASK_CONSTRUCTION_INC
#undef free
#undef malloc

static dserver_rpc_architecture_t native_architecture(void) {
#if __x86_64__
	return dserver_rpc_architecture_x86_64;
#elif __i386__
	return dserver_rpc_architecture_i386;
#elif __aarch64__
	return dserver_rpc_architecture_arm64;
#elif __arm__
	return dserver_rpc_architecture_arm32;
#else
#error Unsupported host architecture
#endif
}

static dtape_task_t* attach_context(void* context) {
#if TASK_CONSTRUCTION_SEPARATE_ATTACH
	return dtape_task_attach_kernel_context(context);
#else
	// Previous production API for the SAME trusted context-attachment operation.
	// This adapter adds no policy; every assertion below remains enabled.
	return dtape_task_create(NULL, 0, context, native_architecture());
#endif
}

static bool guest_tokens_match(const dtape_task_t* task) {
	const dtape_credentials_t* ids = &task->credentials;
	return task->xnu_task.sec_token.val[0] == ids->effective_uid &&
		task->xnu_task.sec_token.val[1] == ids->effective_gid &&
		task->xnu_task.audit_token.val[1] == ids->effective_uid &&
		task->xnu_task.audit_token.val[2] == ids->effective_gid &&
		task->xnu_task.audit_token.val[3] == ids->real_uid &&
		task->xnu_task.audit_token.val[4] == ids->real_gid &&
		task->xnu_task.audit_token.val[5] == task->saved_pid;
}
static bool enabled_with_final_tokens(const dtape_task_t* task) {
	return task->xnu_task.ipc_enabled &&
		memcmp(&task->xnu_task.enabled_security, &task->xnu_task.sec_token, sizeof(security_token_t)) == 0 &&
		memcmp(&task->xnu_task.enabled_audit, &task->xnu_task.audit_token, sizeof(audit_token_t)) == 0;
}
static bool kernel_tokens_match(const dtape_task_t* task) {
	audit_token_t expected_audit = KERNEL_AUDIT_TOKEN;
#if TASK_CONSTRUCTION_NATIVE_PROC
	expected_audit.val[7] = task->bsd_proc->p_idversion;
#endif
	return memcmp(&task->xnu_task.sec_token, &KERNEL_SECURITY_TOKEN, sizeof(security_token_t)) == 0 &&
		memcmp(&task->xnu_task.audit_token, &expected_audit, sizeof(audit_token_t)) == 0;
}

static int kernel_context, other_context;
static void initialize_kernel(void) { dtape_task_init(); }
static void attach_nonnull(void) { (void)attach_context(&kernel_context); }
static void attach_null(void) { (void)attach_context(NULL); }
static void attach_other(void) { (void)attach_context(&other_context); }
static void expect_panic(void (*operation)(void), const char* message) {
	jmp_buf expected;
	jmp_buf* previous = panic_target;
	panic_target = &expected;
	if (setjmp(expected) == 0) { operation(); CHECK(false, message); }
	else CHECK(true, message);
	panic_target = previous;
}

static void test_kernel_attachment(void) {
	expect_panic(attach_nonnull, "kernel attachment requires prior explicit initialization");
	CHECK(!kernel_task && allocation_count == 0, "premature attachment does not allocate or publish a task");
	dtape_task_init();
	dtape_task_t* kernel = dtape_task_for_xnu_task(kernel_task);
	CHECK(kernel && kernel->saved_pid == 0 && !kernel->context && kernel_tokens_match(kernel),
		"explicit initialization creates the distinguished kernel task without a Process context");
	CHECK(enabled_with_final_tokens(kernel), "kernel identity is initialized before IPC enablement");
	size_t original_allocations = allocation_count;
	unsigned int original_references = kernel->xnu_task.ref_count;
	unsigned int original_acquisitions = reference_acquisitions;
	expect_panic(initialize_kernel, "repeated kernel initialization is rejected");
	expect_panic(attach_null, "a NULL kernel Process context is rejected");
	CHECK(kernel_task == &kernel->xnu_task && !kernel->context && allocation_count == original_allocations,
		"rejected initialization and attachment preserve the kernel object");
#if TASK_CONSTRUCTION_NATIVE_PROC
	CHECK(dtape_proc_find(0) == kernel->bsd_proc && dtape_task_for_proc(kernel->bsd_proc) == kernel,
		"rejected repeated initialization preserves the existing native process registry");
#endif
	dtape_task_t* attached = attach_context(&kernel_context);
	CHECK(attached == kernel && kernel->context == &kernel_context && allocation_count == original_allocations,
		"trusted attachment transfers the existing kernel object without allocation");
	CHECK(kernel->xnu_task.ref_count == original_references && reference_acquisitions == original_acquisitions && kernel_tokens_match(kernel),
		"attachment preserves the original owning reference and distinguished identity");
	expect_panic(attach_other, "a second kernel Process context is rejected");
	CHECK(kernel->context == &kernel_context && kernel_task == &kernel->xnu_task && kernel_tokens_match(kernel),
		"repeated attachment cannot replace the context or alter kernel tokens");
}

static void test_guest_before_kernel(void) {
	dtape_task_t* guest = dtape_task_create(NULL, 0, &other_context, native_architecture());
	CHECK(guest && guest->context == &other_context && !kernel_task,
		"a zero-NSID public creation before kernel startup remains an independent guest");
	CHECK(guest_tokens_match(guest) && enabled_with_final_tokens(guest),
		"that guest has coherent identity before its IPC space is enabled");
}

static void test_guest_before_attachment(void) {
	dtape_task_init();
	dtape_task_t* kernel = dtape_task_for_xnu_task(kernel_task);
	dtape_task_t* guest = dtape_task_create(NULL, 0, NULL, native_architecture());
	CHECK(guest != kernel && kernel_task == &kernel->xnu_task && !kernel->context,
		"zero-NSID guest creation cannot claim an initialized but unattached kernel task");
	CHECK(!guest->context && guest_tokens_match(guest) && enabled_with_final_tokens(guest),
		"a NULL-context guest still follows the guest identity initializer");
	CHECK(attach_context(&kernel_context) == kernel && kernel->context == &kernel_context && !guest->context,
		"later trusted attachment updates only the kernel object's context");
}

static void test_guest_after_kernel(void) {
	dtape_task_init();
	dtape_task_t* kernel = attach_context(&kernel_context);
	unsigned int original_references = kernel->xnu_task.ref_count;
	const uint32_t ids[] = {1, 42, UINT32_MAX, 0};
	for (size_t index = 0; index < sizeof(ids) / sizeof(ids[0]); ++index) {
		dtape_task_t* guest = dtape_task_create(NULL, ids[index], &other_context, native_architecture());
		CHECK(guest != kernel && kernel_task == &kernel->xnu_task && kernel->context == &kernel_context,
			"a parentless public creation never aliases or recontextualizes the kernel");
		CHECK(guest->saved_pid == ids[index] && guest_tokens_match(guest) && enabled_with_final_tokens(guest),
			"public creation records the requested NSID with coherent guest tokens");
	}
	CHECK(kernel_tokens_match(kernel) && kernel->xnu_task.ref_count == original_references,
		"all guest creations preserve the distinguished kernel object and owning reference");
}

static void test_invoking_guest(void) {
	dtape_task_init();
	const dserver_rpc_architecture_t arch = native_architecture();
	const dtape_credentials_t expected = { 501, 501, 501, 20, 20, 20 };
	CHECK(!dtape_task_create_invoking(1, &other_context, arch, 0, 20) &&
		!dtape_task_create_invoking(1, &other_context, arch, 501, 0) &&
		!dtape_task_create_invoking(1, &other_context, arch, UINT32_MAX, 20) &&
		!dtape_task_create_invoking(1, &other_context, arch, 501, UINT32_MAX),
		"an ordinary guest requires non-root, assigned IDs");
	dtape_task_t* guest = dtape_task_create_invoking(1, &other_context, arch, 501, 20);
	CHECK(guest && dtape_credentials_equal(&guest->credentials, &expected) &&
		!guest->credentials_tainted && guest_tokens_match(guest) && enabled_with_final_tokens(guest),
		"all invoking IDs and both tokens are final before guest IPC is enabled");
	CHECK(guest && !dtape_task_allows_external_observers(guest),
		"supervisor enrollment excludes observers without a credential transition");
	dtape_task_t* child = dtape_task_create(guest, 2, &other_context, arch);
	CHECK(child && !dtape_task_allows_external_observers(child) &&
		!child->credentials_tainted && dtape_credentials_equal(&child->credentials, &expected) &&
		guest_tokens_match(child),
		"the enrolled child inherits observer exclusion and the untainted invoking identity");
}

static void test_parent_and_replacement(void) {
	dtape_task_init();
	dtape_task_t* kernel = attach_context(&kernel_context);
	dtape_task_t* parent = dtape_task_create(kernel, 50, &other_context, native_architecture());
	CHECK(parent != kernel && guest_tokens_match(parent) && enabled_with_final_tokens(parent) && kernel_tokens_match(kernel),
		"a guest copied from the kernel receives guest tokens without changing the kernel");
	fixture_drop_ids(parent, 501, 20);
	parent->xnu_task.audit_token.val[0] = 91;
	parent->xnu_task.audit_token.val[6] = 92;
	parent->xnu_task.audit_token.val[7] = 93;
	dtape_task_t* child = dtape_task_create(parent, 51, &other_context, native_architecture());
	dtape_task_t* replacement = dtape_task_create(parent, 50, &other_context, native_architecture());
	CHECK(child != parent && replacement != parent && child != replacement &&
		guest_tokens_match(child) && guest_tokens_match(replacement) &&
		child->credentials.effective_uid == 501 && replacement->credentials.effective_gid == 20,
		"child and same-NSID replacement creation keep the parent's authoritative guest identity");
	CHECK(child->credentials_tainted && replacement->credentials_tainted &&
		child->xnu_task.audit_token.val[0] == 91 && replacement->xnu_task.audit_token.val[6] == 92 &&
#if TASK_CONSTRUCTION_NATIVE_PROC
		child->xnu_task.audit_token.val[7] == (uint32_t)child->bsd_proc->p_idversion &&
		replacement->xnu_task.audit_token.val[7] == (uint32_t)replacement->bsd_proc->p_idversion &&
		replacement->bsd_proc->p_idversion != parent->bsd_proc->p_idversion &&
#else
		replacement->xnu_task.audit_token.val[7] == 93 &&
#endif
		enabled_with_final_tokens(child) && enabled_with_final_tokens(replacement),
		"guest creation preserves taint and unrelated audit words while assigning the new native PID version before IPC enablement");
#if TASK_CONSTRUCTION_NATIVE_PROC
	CHECK(child->bsd_proc->p_uniqueid != parent->bsd_proc->p_uniqueid &&
		child->bsd_proc->p_puniqueid == parent->bsd_proc->p_uniqueid &&
		replacement->bsd_proc->p_uniqueid == parent->bsd_proc->p_uniqueid &&
		replacement->bsd_proc->p_puniqueid == parent->bsd_proc->p_puniqueid &&
		replacement->bsd_proc->p_start.tv_sec == parent->bsd_proc->p_start.tv_sec &&
		replacement->bsd_proc->p_start.tv_usec == parent->bsd_proc->p_start.tv_usec,
		"fork assigns a new native identity and exec preserves the process identity and start time");
#endif
	CHECK(kernel_task == &kernel->xnu_task && kernel->context == &kernel_context && kernel_tokens_match(kernel),
		"guest inheritance and replacement leave kernel role and identity intact");
}

#if TASK_CONSTRUCTION_RESTRICTED_EXEC
static void test_restricted_candidate(void) {
	dtape_task_init();
	dtape_task_t* kernel = attach_context(&kernel_context);
	dtape_task_t* parent = dtape_task_create(kernel, 50, &other_context, native_architecture());
	fixture_drop_ids(parent, 501, 20);
	struct fixture_ipc_port unprivileged = {1}, privileged = {1};
	parent->xnu_task.exc_actions[1] = (struct fixture_exception_action){&unprivileged, 1, 2, false};
	parent->xnu_task.exc_actions[2] = (struct fixture_exception_action){&privileged, 3, 4, true};
	dtape_task_t* ordinary = dtape_task_create(parent, 50, &other_context, native_architecture());
	CHECK(ordinary && ordinary->xnu_task.enabled_exception_rights == 2 &&
		unprivileged.send_rights == 2 && privileged.send_rights == 2,
		"ordinary replacement retains its existing exception inheritance");
	dtape_task_t* restricted = dtape_task_create_restricted_exec(parent, 50, &other_context, native_architecture());
	CHECK(restricted && restricted->xnu_task.enabled_exception_rights == 0 &&
		restricted->xnu_task.exc_actions[1].port == IP_NULL && restricted->xnu_task.exc_actions[2].port == IP_NULL &&
		!restricted->xnu_task.exc_actions[2].privileged,
		"restricted candidate discards both inherited exception observers before IPC enablement");
	CHECK(unprivileged.send_rights == 2 && privileged.send_rights == 2 &&
		parent->xnu_task.exc_actions[1].port == &unprivileged && parent->xnu_task.exc_actions[2].port == &privileged,
		"only candidate copies are released; previous task and ordinary replacement retain their rights");
	CHECK(restricted && restricted->credentials.effective_uid == 501 && restricted->credentials.effective_gid == 20 &&
		restricted->credentials_tainted && enabled_with_final_tokens(restricted),
		"observer-free restricted candidate retains prior credentials and taint");
	CHECK(dtape_task_allows_external_observers(ordinary) &&
		!dtape_task_allows_external_observers(restricted) && !dtape_task_allows_external_observers(NULL),
		"observer eligibility follows the exact retained task even with identical PID and context");
	task_t self = &restricted->xnu_task, other = &ordinary->xnu_task;
	CHECK(dtape_task_port_observer_allowed(restricted, self, self) &&
		!dtape_task_port_observer_allowed(restricted, self, other) &&
		!dtape_task_port_observer_allowed(restricted, other, self) &&
		!dtape_task_port_observer_allowed(restricted, other, other) &&
		dtape_task_port_observer_allowed(ordinary, self, self),
		"protected task port is eligible only for self delivery into its own IPC space");
	dtape_task_t* successor = dtape_task_create(restricted, 50, &other_context, native_architecture());
	CHECK(successor && !dtape_task_allows_external_observers(successor),
		"ordinary replacement retains restricted lineage");
	dtape_task_t* inherited = dtape_task_create(restricted, 52, &other_context, native_architecture());
	CHECK(inherited && !dtape_task_allows_external_observers(inherited) &&
		dtape_task_allows_external_observers(parent), "fork retains protection without changing predecessor access");
	CHECK(!dtape_task_create_restricted_exec(parent, 51, &other_context, native_architecture()) &&
		!dtape_task_create_restricted_exec(parent, 50, &kernel_context, native_architecture()) &&
		!dtape_task_create_restricted_exec(NULL, 50, &other_context, native_architecture()) &&
		!dtape_task_create_restricted_exec(kernel, 0, &kernel_context, native_architecture()),
		"restricted constructor never accepts unrelated process, absent parent or kernel task");
}
#endif

static void test_allocation_failures(void) {
	fail_next_allocation = true;
	expect_panic(initialize_kernel, "kernel allocation failure is reported through the existing fatal path");
	CHECK(!kernel_task && allocation_count == 0, "failed kernel allocation publishes no task");
	dtape_task_init();
	dtape_task_t* kernel = attach_context(&kernel_context);
	fail_next_allocation = true;
	CHECK(dtape_task_create(NULL, 0, &other_context, native_architecture()) == NULL,
		"failed guest allocation returns NULL instead of returning the kernel task");
	CHECK(allocation_count == 1 && kernel_task == &kernel->xnu_task && kernel->context == &kernel_context && kernel_tokens_match(kernel),
		"guest allocation failure preserves kernel storage, context and tokens");
}

static void run_case(void (*test)(void), const char* name) {
	jmp_buf unexpected;
	panic_target = &unexpected;
	if (setjmp(unexpected) == 0) test();
	else { ++checks; ++failures; printf("FAIL %s: unexpected panic: %s\n", name, panic_message); }
	panic_target = NULL;
#if TASK_CONSTRUCTION_NATIVE_PROC
	// Each case models a fresh server lifetime. The fixture frees native proc
	// allocations directly instead of using the full production task destructor;
	// detach the registry head before those objects cease to exist.
	if (dtape_proc_list_lock.locked) abort();
	LIST_INIT(&dtape_proc_list);
#endif
	for (size_t index = 0; index < allocation_count; ++index) {
		dtape_task_t* task = allocations[index];
		if (!task) continue;
		lck_mtx_destroy(&task->xnu_task.lock, LCK_GRP_NULL);
		dtape_vm_map_destroy(task->xnu_task.map);
		free(task);
	}
	for (size_t i = 0; i < native_allocation_count; ++i) free(native_allocations[i]);
	native_allocation_count = 0;
	allocation_count = 0;
	reference_acquisitions = 0;
	fail_next_allocation = false;
	kernel_task = NULL;
}

int main(void) {
	run_case(test_kernel_attachment, "kernel attachment");
	run_case(test_guest_before_kernel, "guest before kernel");
	run_case(test_guest_before_attachment, "guest before attachment");
	run_case(test_guest_after_kernel, "guest after kernel");
	run_case(test_invoking_guest, "invoking guest");
	run_case(test_parent_and_replacement, "parent and replacement");
#if TASK_CONSTRUCTION_RESTRICTED_EXEC
	run_case(test_restricted_candidate, "restricted candidate");
#endif
	run_case(test_allocation_failures, "allocation failures");
	printf("%s (%d failures, %d checks)\n", failures ? "FAILED" : "OK", failures, checks);
	fflush(stdout);
	return failures != 0;
}
