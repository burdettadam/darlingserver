# Error-aware reads of the effective guest UID

The old `Process::guestUID` held a native shared Process lock while calling
`dtape_task_uidgid`. That helper takes a task mutex which can suspend the
microthread. The configuration setters also read an unretained raw current-task
pointer through that helper. Neither interface could report that the process
or its selected task was gone.

`guestUID(uint32_t& uid)` now delegates to the existing
`Process::credentials(GET, 0, 0, ...)` boundary. It returns zero or negative host
errno and writes the effective UID only on success. High unsigned IDs remain
valid output values; they are never folded into the status. The declaration
states that callers must not hold a native server lock across this operation.

## Consumer behavior

All five production consumer sites now distinguish a lookup failure from a
known identity:

| Consumer | Handling of an unsuccessful identity read |
|---|---|
| `Call::SetSystemConfig` | Sends the negative error and returns before reading guest memory or applying global configuration. |
| `Call::SetPlatformIdentity` | The same boundary applies before reading or applying platform identity. |
| `lookUpCodeSigningTarget` | Propagates the negative error when a cross-process modification needs a root check. Existing self and read-only selection paths remain unchanged. |
| `Call::_mediateAttach` | Converts the negative status to the existing positive errno convention used by `SetTracer`; no attachment is approved from an unavailable UID. |
| `DTapeHooks::dtape_hook_task_port_allowed` | Returns false when a required caller or target UID query fails. This occurs before warning-mode policy can turn a rule denial into an allowance. |

The existing policy-off branches and task-port self branch continue to avoid
UID queries. The self rule ignores its UID operands, just as before. Known
identity decisions still use the unchanged `taskPortRule`, `attachRule`, and
`applyPolicy` functions. This does not change the code-signing policy model.

## Lock and call-site audit

`guestUID` adds no lock of its own. Its existing Process operation retains the
selected task while the native Process lock is held, attempts the task mutex
without suspending, and reads only after a successful attempt. Contention
releases the native lock before waiting and repeats current-task selection.
Final task release remains outside the native lock.

The configuration and code-signing consumers run inside managed RPC processing.
They hold no outer Process lock when querying a UID. `codeSigningState` and
`SystemConfig::current` return snapshots after releasing their own locks;
registry lookup also releases its lock before returning its shared pointer.

The task-port hook has two compiled C call sites:

- `task_for_pid_internal` in `duct-tape/src/task.c` calls the hook after task
  lookup and before task-to-port conversion/copyout. The earlier port-name
  conversion returns without retaining a port lock across the hook.
- `processor_set_tasks_internal` in `duct-tape/src/processor.c` calls it after
  obtaining the task list and before converting its retained tasks to ports.
  The registry's task-list snapshot is already unlocked.

Neither call site holds a task, IPC, or native Process lock at hook dispatch.
They use retained tasks according to the existing lookup/list interface. The
correctness of those acquisition routes and the authorization generation
coupling described below remain separate lifecycle work.

## Host tests

`tests/run-host.sh guest_uid` and CTest `darlingserver_guest_uid` reuse the
existing Process credential fixture with the actual UID reader and credential
implementation. Its 15 checks cover root, a distinct high effective UID,
untouched output on failure, reference release, and task replacement/exit/removal
while a read waits. The same forced contention test continues to cover the
existing credential setter and taint-query modes.

`tests/run-host.sh identity_readers` and CTest `darlingserver_identity_readers`
compile the actual five consumer functions, the existing pure code-signing
policy rules, and the real CSR helper. Configuration, memory, reply delivery and
Process lookup containers are stand-ins with controlled UID results. The 26
checks cover error sign conventions, exactly one configuration reply, absence
of memory/global side effects on error, caller and target failures under both
enforce/warn policies, known-identity allow/deny behavior, and preserved off/self
paths. The server hook's outer indentation is removed for the common function
extractor; its body is otherwise unchanged.

Running that consumer fixture against the actual pre-fix source at
`08d1da9be75228fb2bd21db89406633440cbe3ab` fails 14 checks. The fixture includes
the old no-status accessor only to compile that negative control. The Process
fixture separately establishes the new accessor's locking and lifetime behavior.

The new reader/consumer tests and the existing Process credential/taint modes
pass as four CTests with CMake 3.13 and AddressSanitizer/UndefinedBehaviorSanitizer.
Leak detection was disabled because it is unavailable in the executor.

## Scope and remaining qualification

This is based on the published taint-query branch. Composition with the separate
legacy RPC closure removes the remaining production `dtape_task_uidgid` call;
that closure is not duplicated here. No wire layout, group operation, native
host credential, or guest setter policy changes in this patch.

These reads do **not** form one atomic cross-process authorization snapshot.
Caller UID, target UID, code-signing state and the retained task-port object can
still span different exec/credential generations. The existing raw task
lookup/list acquisition paths also need their own lifecycle review. This patch
fixes the native-lock wait and failure-propagation boundaries; it does not
certify complete task-port/ptrace authorization or activate the credential
cohort. Full matched build and guest tests remain required.

The implementation reuses existing Darling state, lock machinery, policies and
error conventions. No external implementation, restricted source, disassembly,
or application-specific behavior informed the change.
