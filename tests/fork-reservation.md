# Fork credential reservation foundation

This branch supplies a server-owned snapshot, a descriptor lifetime primitive,
and issuer-bound per-operation installation completion.
It does **not** add or activate a fork RPC, register a child, replace the existing
fork wait, or establish that a complete guest fork works. Real snapshots include
the stored sticky credential-change taint. That state is conservative: trusted
set-ID exec and clean-exec reset remain incomplete, as described in
[credential-taint.md](credential-taint.md). A snapshot with unavailable taint
still fails consumption as `IncompleteCredentials`.

The completion foundation is compiled production code, but the native client
does not create or consume it. It does not activate an admission barrier, prove
native parentage, install a guest child or replace the existing fork-wait RPC.

## Authority boundary

The private pipe writer is a **deliberately delegable, one-use authority** to
instantiate captured guest state. It is not proof of native parentage. The
issuer can pass it to another process, just as it can retain another privileged
descriptor or helper. A normal caller can request only its own current state;
no RPC may accept a client-supplied ID, token, group or taint snapshot.

An ordinary permanent credential drop must not accidentally keep an internal
reservation open. The normal fork client must close it on every completion and
failure path, and close unrelated reservations inherited from other threads.
Intentionally retaining or delegating authority is part of this private
capability boundary. It is not a Darwin compatibility quirk or a promise of
isolation from the native host user. Host-native UIDs remain unchanged.

Linux [unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html) specifies that
SCM_RIGHTS transfers a reference to an open file description. Such a reference
can come from inheritance or deliberate transfer; [kcmp(2)](https://man7.org/linux/man-pages/man2/kcmp.2.html)
also identifies both mechanisms. [getppid(2)](https://man7.org/linux/man-pages/man2/getppid.2.html)
reports a reaper after the original parent dies. Therefore neither FD possession
nor a late parent-PID lookup proves which native fork created a recipient.
The native test demonstrates deliberate transfer and concurrent inheritance.

## Native-boundary activation prerequisites

The reviewed [mldr native-fork bridge][native-fork] locks its socket bitmap,
calls native libc `fork`, and performs parent/child cleanup after that call
returns. The [XNU fork wrapper][guest-fork] performs child bookkeeping and
check-in afterward. The exposed bridge has no hook immediately around kernel
creation inside native libc. Linux's [fork documentation][fork-manual] and
[pthread_atfork documentation][atfork-manual] describe prepare callbacks before
creation and parent/child callbacks afterward, with defined registration order.
Registering another callback does not establish that its position brackets every
mutation-capable handler. A barrier around the whole libc call therefore still
needs a callback/reentrancy and lock-order proof. Replacing libc fork with a raw
system call would discard existing library obligations and is not this change.

The desired admission interval is Process-owned logical state, not a native
C++ lock held across RPC. It must include the coherent snapshot and actual native
creation, and release conflicting parent mutations before waiting for child
check-in. State changed after preparation but before native creation cannot be
silently omitted. Architecture, vchroot, image/code-signing state and inherited
special ports need their corresponding capture/install policy as well.

An authenticated live-parent relationship and pinned native lifetimes can
support that observed relationship. After the parent exits, a later `PPid`
lookup identifies a reaper; a pidfd pins a process lifetime but does not restore
historical lineage. A transferable pipe is likewise not a birth record. Before
activation, the protocol must establish a creation-to-parent binding that
survives the required orphan case and rejects unrelated registration. No new
check-in RPC or guessed historical-parent fallback is introduced here.

The intended internal/RPC responsibilities, without a selected wire ABI, are:

| Stage | Required authority and outcome |
|---|---|
| Prepare | Authenticate the current Process, admit the operation, capture its coherent state, and issue only its own reservation. |
| Native creation | Establish the actual fork boundary and bound child lifetime; preserve libc callbacks and release parent mutation admission before the child wait. |
| Child installation | Independently validate that child binding, consume once under registration exclusion, install all inherited state, then finish the server-private completion handle. |
| Parent completion | Query/wait against the exact issuer and operation; retry interruption for that operation, and report installation failure separately from transport failure. |
| Termination | Close ordinary client authority, cancel uncreated work, preserve an established child's inherited state after parent death, and terminate the correct waiter on rejected construction or child death. |

The foundation also supports explicit [prepared development filesystem
installation](process-filesystem.md#prepared-fork-and-successful-exec-lifecycle).
Only that internal state installation and the completion foundation are implemented.
The actual fork-boundary and full credential-transition runtime gates remain
unchanged and unqualified by these host controls.

## Implemented properties

`Process::tryCaptureForkCredentials` holds the Process shared lock while trying
the current task's credential lock without suspension. The Process lock freezes
task selection and supplementary groups; the task lock freezes all six IDs,
both Mach tokens and the stored sticky taint. The same locked copy supplies the
taint value; a separate `dtape_task_is_tainted` call could observe another epoch
and can suspend, so it is not used under the Process lock. A busy task returns
`-EAGAIN`; callers must release native locks before waiting and retry the current
selection. An exited parent returns
`-ESRCH`. The successful copy is the snapshot's linearization point; it is not
yet connected to the actual native fork boundary.

The snapshot retains the selected task and Process context. Later credential,
taint or group changes, task replacement, or removal of the parent from the
registry do not change that snapshot. Its task deleter posts a cleanup job
prepared before retention, keeping the exact task and Process context through
that release. Shared-control-block allocation failure, snapshot allocation
failure and final destruction all use the same nonthrowing post. See
[fork-snapshot lifetime](fork-snapshot-lifetime.md) for the failure controls.

`ForkReservation` creates both pipe endpoints with `O_CLOEXEC`. It keeps the read
endpoint open, pinning the pipe inode. A candidate must be an actual transferred
write descriptor for that device/inode pair; an integer, client-reported inode,
unrelated pipe, or read endpoint cannot consume the reservation. A mutex makes
consumption terminal, rejects replay, and records the winning native PID.

`consume` takes a **server-derived** registration decision. Its caller must hold
the process registry's registration lock across that decision and consumption,
use the kernel message PID, reject already-registered recipients, and supply
the exact pending child Process. The record holds that recipient weakly.
Preparation and commit both check the PID, Process address and shared owner.
Credential-lock contention preserves this binding for retry. Neither PID nor
address reuse transfers it to a replacement. These checks establish continuity
of a registry object only. They do not authenticate native birth, register a
child or permit inheritance of a protected startup filesystem.
If later child construction fails, the consumed authority stays spent.

The retained state of a pending reservation is released only when its read
endpoint reports HUP. Linux [pipe(7)](https://man7.org/linux/man-pages/man7/pipe.7.html)
ties EOF to closure of every writer. Duplicated, inherited, and queued SCM_RIGHTS
references count toward that lifetime. No guessed PID or expiry timer is used.
`abandonIfUnreferenced` drops its snapshot outside its native mutex.

## Per-operation installation completion

Creation now requires the originating `Process` in the captured state. The
record retains a weak reference to that exact shared ownership identity,
independently of the snapshot that consumption transfers. `completionStatus`
and `completionDescriptor` require that issuer; matching a PID or reusing the
same Process address under a new shared ownership block does not match it.
The weak reference avoids a Process-to-operation ownership cycle. The caller
must obtain its Process from authenticated server dispatch, not client fields.

Successful `consume` returns both the snapshot and a move-only, server-private
`Completion`. The handle owns the right to finish that particular record; no
numeric child PID or client token can complete another operation. It retains
the record if the reservation wrapper is released. It does not authenticate the
native child's lineage and must not be exposed as such.

| Phase | Meaning |
|---|---|
| `Pending` | Authority exists; no child has consumed it. |
| `Installing` | Consumption spent the authority and transferred the snapshot; installation has not been reported complete. |
| `Installed` | The handle's owner explicitly reported complete installation. |
| `Failed` | Explicit failure or loss of an unfinished installation handle. |
| `Abandoned` | The pending authority lost all writers before consumption. |

`installed()` must be called only after complete child installation and
publication. `fail(positive_errno)` records its negative errno. Destroying an
unfinished handle, including construction unwinding, records `-ECANCELED`.
Move assignment cancels its displaced unfinished operation before taking the
replacement. Completion is terminal; repeated completion and late callbacks
cannot rewrite an outcome, restore spent authority or affect another operation.
Parent disappearance does not itself cancel a handle already held for child
installation. Native death monitoring and historical lineage are still part of
the unconnected protocol.

Each record owns a separate [eventfd][eventfd-manual], created nonblocking and
close-on-exec. Terminal state and notification result become visible together
under the short record mutex. The fixed-size nonblocking write performs no RPC,
task release or microthread wait. Snapshot destruction occurs outside this
mutex. Observers retain the server-only descriptor and observe readiness without
reading or writing its counter; readiness remains until the record is released.

Readiness alone is insufficient. `installedAndNotified()` requires `Installed`,
zero installation error and zero notification error. A failed notification is
returned by explicit completion and retained in `notificationError`; it neither
undoes an installation already reported by the caller nor becomes success on a
later retry. An eventual wait/monitor integration must handle that transport
failure explicitly, including a failure recorded during unwinding, rather than
waiting indefinitely for an event that was not delivered. No such integration
is claimed here.

## Conditions required before client activation

1. **Finish the state.** Stored ID-change taint is captured. Complete the trusted
   set-ID/clean-exec behavior described by the public
   [issetugid(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/issetugid.2.html)
   contract, and install the captured state in the child. Unavailable state must
   remain distinct from false.
   Define capture/restoration of the other Process state needed by fork, including
   architecture, vchroot, code-signing state, executable identity and special ports.
   Retaining a parent Process does not make its mutable post-exec fields a snapshot.
2. **Append the protocol.** A prepare RPC captures the authenticated caller during
   its public `fork` call and returns the writer through existing `@fd` support.
   A new child check-in consumes it. Preserve old RPC numbers and validate message
   sizes/descriptor indices before reading bodies. The child supplies no credentials
   and cannot choose a privileged parent by a claimed namespace PID.
3. **Authenticate registration.** Bind consumption to the native message PID,
   pin that process's lifetime, validate its namespace identity, and atomically
   exclude an existing registration. Install the snapshot before exposing the
   child task; derive child-specific audit fields from its server registration.
   Legacy initial-registration paths must not remain a bypass of this authority.
4. **Keep client descriptors private.** Receive the authority with CLOEXEC already
   set, not with a later racy `fcntl`. Guard it against ordinary guest close calls.
   Coordinate insertion with concurrent native fork so another fork cannot inherit
   an untracked descriptor. A child preserves only its own authority and closes
   every unrelated reservation before returning to guest code. The current
   guard-table postfork cleanup alone needs an explicit exception for that one FD.
   No normal fork, failed fork, interrupted wait, successful exec or permanent
   credential-drop path may leak a reservation.
5. **Connect completion per reservation.** The existing process-wide semaphore can
   wake the wrong parent thread during concurrent forks. The foundation now stores
   issuer identity and completion independently of the moved snapshot. Parent waits must
   identify this reservation and its bound child; closing the parent copy after
   native fork failure must permit immediate last-writer reclamation. Parent death
   must not invalidate an authority still held by its child.
6. **Complete errors and lifetime.** Rejected check-ins must receive a bounded
   error instead of being silently discarded. Construction failure and child death
   before successful check-in must release the appropriate parent waiter. Register
   the read endpoint with `Monitor`, remove terminal entries when their remaining
   descriptor holders are gone, and avoid cycles among monitors, entries and tasks.
   No task release or suspending kernel operation may occur under a native mutex.

## Proposed normal-client descriptor sequence

The current libsystem_kernel `dserver-rpc-defs.h` receives messages with
`recvmsg(..., 0)`. A sender's FD_CLOEXEC bit is not conveyed by SCM_RIGHTS.
Introduce an opt-in generated receive mode for the prepare reply that uses
`MSG_CMSG_CLOEXEC` atomically on both native recvmsg and socketcall paths.
Do not silently change the descriptor flags of unrelated, user-visible RPCs.

This is a descriptor-management sequence, not a resolved native-boundary
ordering mechanism. The callback/admission and historical-child prerequisites
above must be satisfied before using it to activate fork.

Use one internal gate for normal fork preparation and the native fork boundary.
It serializes those short boundaries; release it before waiting for the child's
check-in, and allow unrelated parent RPCs and credential changes to proceed.
The sequence to implement and test is:

1. Save the full native signal mask and block ordinary guest handlers before
   acquiring the fork gate. Keep the internal RPC/S2C mechanisms usable; do not
   extend the psynch bookkeeping lock across a potentially waiting RPC. Check
   cancellation and native atfork lock ordering before enabling the gate.
2. Call prepare, receive the authority with CLOEXEC, and add it to the existing
   guard table with prevent-close and close-on-fork flags. All normal fork calls
   use the same gate, closing the receive-to-guard inheritance race. If reception,
   guard insertion or native fork fails, close any acquired writer, remove its
   guard entry, release the gate and restore the original mask before returning.
3. Keep the existing psynch/native-libc fork sequence. In the parent, release
   the fork gate after native fork returns, before the reservation-specific
   completion wait. Other parent threads may now fork concurrently. Keep this
   writer guarded until its own wait completes; retry interruptions against the
   same authority, then remove the guard and close the writer on every outcome.
4. In the child, reset inherited bookkeeping/loader locks in their current order.
   Extend guard-table postfork cleanup with an explicit preserve-one-descriptor
   argument; it closes the other reservations along with existing close-on-fork
   entries. Reset the child copy of the fork gate. Preserve the outer signal mask
   until the new RPC socket/lifetime endpoint exists and check-in has completed.
5. Pass the preserved authority to the new check-in, then remove its guard and
   close it before any guest handler or user code can run. A fatal check-in path
   must terminate through native cleanup that closes remaining descriptors; the
   parent's completion path must still learn that outcome without waiting forever.

The server retains per-reservation issuer/completion state until these writers
are gone; it cannot remove that record merely because the child consumed the
snapshot. A failed or completed ordinary fork leaves no authority behind.
An actual fork can precede another thread's credential drop; its private snapshot
must then survive that later mutation. Preparation alone does not establish that
ordering. The parent must not hold a blanket credential/RPC freeze until child
registration.

## Validation

The normal CTest suite discovers `darlingserver_fork_reservation`,
`darlingserver_fork_snapshot` and `darlingserver_fork_completion`. The same real
sources run through:

```sh
tests/run-host.sh fork_reservation
tests/run-host.sh fork_snapshot
tests/run-host.sh fork_completion
```

The first test uses real pipes, native fork, kernel credentials, and the existing
Message/SCM_RIGHTS implementation. It covers endpoint validation, replay,
concurrent consumption, queued and inherited FD lifetime, dropped replies,
explicit delegation, and absent-taint rejection. The second compiles the real
Process capture and credential-copy code with a native task-lock container and
instrumented task references/kernel scheduling. It checks contention, immutable
capture across replacement, parent death, and final release context. A real
credential setter runs at a forced task-unlock boundary, checking that a snapshot
gets the old IDs and old taint together while the next gets the new IDs and taint.
Omitting taint or reading it in a separate epoch fails that regression.

The completion control uses the real reservation and FD sources, native
pipe/eventfd/poll and threads. Only Process storage/identity is a fixture; it
does not execute native child registration. Its 37 checks cover issuer ownership
and exact address reuse, snapshot transfer, explicit failure and construction
unwinding, move ownership, out-of-order independent operations, competing
consumption, last-writer abandonment, reentrant snapshot destruction, retained
record lifetime, notification saturation and every factory allocation failure.
The saturation control deliberately faults the otherwise server-private counter
and requires the actual `EAGAIN` to remain a notification failure.

`tests/run-host.sh fork_issuer [source-root]` runs only the existing factory's
missing-issuer rejection control, so it can compare the old source without
assuming the newly added completion API exists. It is not a registered substitute
for the full reservation or completion cases. The original socket/SCM_RIGHTS
suite remains intact; an executor denying native UNIX sockets cannot qualify it.

These host results are not guest activation results. Before activation, add and
run guest contracts for normal/failed/concurrent fork, parent death before and
after native fork, child death during check-in, interrupted waits, failed replies,
exec and permanent-drop descriptor closure, privilege/taint inheritance, replay,
and registration collision. They must also verify that native host IDs never
change. Use the source-tree SDK and existing bounded guest runner.

## Provenance

The completion implementation and fixtures are independently written from this
repository's existing Process/reservation/FD contracts and the public Linux
interface documentation linked above. No external code or function body was
copied or translated, and no restricted source or binary inspection was used.
The source inspection establishes the current exposed bridge placement; it does
not prove a future admission mechanism or the runner's callback population.

[native-fork]: https://github.com/burdettadam/darling/blob/a7d32c74d7b7aa046b1eb95e134cb9395af7edb9/src/startup/mldr/elfcalls/native_fork.c
[guest-fork]: https://github.com/burdettadam/darling-xnu/blob/c22807a0d9caf8eec275560cb77bb77f6a4f61f7/darling/src/libsystem_kernel/emulation/src/xnu_syscall/bsd/impl/process/fork.c
[fork-manual]: https://man7.org/linux/man-pages/man2/fork.2.html
[atfork-manual]: https://man7.org/linux/man-pages/man3/pthread_atfork.3.html
[eventfd-manual]: https://man7.org/linux/man-pages/man2/eventfd.2.html
