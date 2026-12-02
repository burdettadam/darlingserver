# Credential token readers

This separate behavior fix builds on the typed credential operation branch.
It copies each pair of Mach sender tokens under the same task lock that protects
credential writes. Exception-port registration uses the authoritative effective
UID under that lock. The preparation implementation could leave the legacy
setter's token at its initial kernel value; the later [coherence change](credential-token-coherence.md)
repairs that writer without changing this reader's authority or locking.

The effective UID determines privilege; a real or saved UID of zero does not
make an effective UID of 501 privileged. This follows the public
[Apple setuid manual][setuid] and the existing exception-port checks' use of an
effective-UID security-token field. This change affects the privilege marker
on newly set/swapped exception actions. It does not reinterpret existing
actions or change which task/thread ports the caller may obtain.

## Lock and lifetime audit

`dtape_task_copy_tokens` holds `xnu_task.lock` for both complete structure
copies. Either output may be null, which permits the existing audit-only
`task_info` request to reuse it. No fields are reconstructed from credentials:
audit identity, PID, session and other token words retain their stored values.
`dtape_task_effective_uid` reads the six-ID state's effective UID under the same
lock. Both helpers release that lock before returning and require a live task.

Only these compiled entry points change:

| Entry point | Evidence that the new read may take the task lock |
|---|---|
| `mach_msg_send` in `ipc/mach_msg.c` | Its entry contract says “Nothing locked.” Allocation and message copy finish before the token read; IPC copyin and send follow it. |
| `ipc_kmsg_get` in `ipc/ipc_kmsg.c` | Its entry contract says “Nothing locked.” The caller `mach_msg_overwrite_trap` has the same contract and calls it before IPC copyin. |
| `mach_msg_overwrite` in `kern/ipc_mig.c` | Its entry contract says “Nothing locked.” The token read precedes IPC copyin and send. |
| `task_info(TASK_AUDIT_TOKEN)` in Duct-tape `src/task.c` | The function has no outer task lock. `task_info_from_user` obtains a retained task with `convert_port_to_task_name`; that conversion releases its port lock before returning. The task reference is released after `task_info`. |
| `thread_set_exception_ports` and `thread_swap_exception_ports` | Their entry contracts say “Nothing locked.” The caller's effective UID is read before `thread_mtx_lock` on the target thread or any port send-right operations. |
| `task_set_exception_ports` and `task_swap_exception_ports` | The same entry contracts apply. The caller's effective UID is read before `itk_lock` on the target task or port send-right operations. |

The message paths retain their original `current_thread()->task` selection.
`current_task()` is the same expression in the imported `kern/task.h`, used by
the exception checks. Duct-tape thread creation takes a task reference and thread
destruction drops it. The copy/authorization helpers therefore use the current
thread's task, without introducing an unlocked Process task-pointer lookup.

The exception routines are MIG entry points. `ipc_kobject_server` also has a
“Nothing locked” entry contract, and dispatches the MIG routine without holding
an IPC port or task lock. Task-port conversion takes references and releases its
temporary port lock before returning. The new credential lock is never held
while acquiring a target IPC/thread lock, copying send rights, doing IPC copyin,
or sending a message. There is consequently no new nested task/port lock order
in these readers.

The existing shared-queue `sq_record_tokens_locked` already runs under the task
lock. Its notification path takes task lock then region lock; attachment takes
the task lock while its region is still private. Those paths stay unchanged,
avoiding recursive acquisition. A scan of the `darlingserver_duct_tape` source
list found no other compiled direct task-token readers needing this change.
The imported `kern/task.c`, `kern/task_policy.c` and `kern/thread_policy.c` have
additional reads but are not in that target; their Duct-tape replacements are
used instead. The original non-Darling conditional branches stay unchanged.

## Host regressions

Run `tests/run-host.sh credential_token_readers` or CTest
`darlingserver_credential_token_readers`. This reuses the existing credential
fixture, pthread task lock, actual credential writers and actual new readers.

The cases check full-token preservation, optional outputs, an explicitly stale root
token, distinct real/saved versus effective IDs, saved-root restoration and high
unsigned IDs. A deterministic transaction test pauses a locked writer after
updating only the security token. A lock-attempt hook in the pthread fixture
lets the writer finish only after the reader has attempted the lock; the reader
must return both completed tokens. No sleeps or scheduler timing assumption are
needed. A concurrent test also exercises real typed setters and readers.

As a negative control, replacing the reader bodies with the prior unlocked
copies and security-token UID lookup fails the stale-root and partial-update
cases. That control deliberately changes the helper bodies; it is not a full
runtime test of an older server revision. The host fixture does not compile the
whole imported IPC implementation or prove a running guest's authorization.

At `f49bb609`, the stale-root case used the internal legacy helper's preparation
behavior to create its adversarial state. The coherence change makes that helper
align its tokens, so the reader test now injects the same stale kernel token
explicitly while authoritative effective UID remains 501. It still requires
unprivileged authorization, no read-side repair and no publication. Replacing
only the authoritative UID read with the security-token UID fails two assertions
in the migrated fixture. The [baseline audit](task-credentials.md#current-token-activation-contract)
and [coherence evidence](credential-token-coherence.md) preserve the transition.

## Activation boundary

The original token-reader component did not itself close the legacy unrestricted
setter or complete the other activation dependencies. In composed server
`f49bb60910dc7661624235d4ab63b33e69efdc7d`, the separate legacy RPC closure and
identity-reader repair leave no production caller of `dtape_task_uidgid`.
Legacy `uidgid` RPC mutations remain rejected. The activation fixture calls the
internal helper directly; its new host pass does not exercise or reopen that
RPC mutation route.

Locked copying returns stored tokens and does not repair initial guest tokens
or the internal legacy writer. The separate coherence change handles those
writers and distinguishes trusted kernel construction from guest creation.
Fork-time reservations, trusted set-ID exec and complete pair semantics also
remain unqualified by these reader tests.

Shared-queue generation publication still happens after a credential writer
releases the task lock. A single-threaded setter receives its reply after that
publication. Concurrent observation of the new UID followed by an inline queue
send before the generation mark needs an explicit runtime ordering test; locked
copies alone do not establish that property. The composed server currently
rejects every `MachSqAttach` request and uses the existing ordinary IPC fallback.
The shared-queue ordering problem is a prerequisite to safely re-enabling that
capability, not a reason to relax the current refusal.

A matched server/client build and fresh-prefix guest tests must cover audit
queries, Mach trailer identities, all four exception-port entry points, temporary
and permanent drops, saved-ID restoration and concurrent changes across ordinary
and shared-queue IPC. These host tests establish the reader contract and locking
regression, not successful sudo replacement or complete activation.

No external implementation was copied. The changes use the existing Darling
task locks, credential state and token layouts; the public manual supplies the
effective-identity contract. No native host credential changes are made.

[setuid]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setuid.2.html
