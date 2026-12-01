# Fork credential reservation foundation

This branch supplies a server-owned snapshot and a descriptor lifetime primitive.
It does **not** add or activate a fork RPC, register a child, replace the existing
fork wait, or establish that a complete guest fork works. Real snapshots include
the stored sticky credential-change taint. That state is conservative: trusted
set-ID exec and clean-exec reset remain incomplete, as described in
[credential-taint.md](credential-taint.md). A snapshot with unavailable taint
still fails consumption as `IncompleteCredentials`.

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

## Implemented properties

`Process::tryCaptureForkCredentials` holds the Process shared lock while trying
the current task's credential lock without suspension. The Process lock freezes
task selection and supplementary groups; the task lock freezes all six IDs,
both Mach tokens and the stored sticky taint. The same locked copy supplies the
taint value; a separate `dtape_task_is_tainted` call could observe another epoch
and can suspend, so it is not used under the Process lock. A busy task returns
`-EAGAIN`; callers must release native locks before waiting and retry the current
selection. An exited parent returns
`-ESRCH`. The successful copy is the credential linearization point.

The snapshot retains the selected task and Process context. Later credential,
taint or group changes, task replacement, or removal of the parent from the
registry do not change that snapshot. Its task deleter schedules `dtape_task_release` through
`Thread::kernelAsync`, keeping the Process context through that release.

`ForkReservation` creates both pipe endpoints with `O_CLOEXEC`. It keeps the read
endpoint open, pinning the pipe inode. A candidate must be an actual transferred
write descriptor for that device/inode pair; an integer, client-reported inode,
unrelated pipe, or read endpoint cannot consume the reservation. A mutex makes
consumption terminal, rejects replay, and records the winning native PID.

`consume` takes a **server-derived** registration decision. Its caller must hold
the process registry's registration lock across that decision and consumption,
use the kernel message PID, and reject already-registered recipients. The
primitive does not substitute for those checks or perform process registration.
If later child construction fails, the consumed authority stays spent.

The retained state of a pending reservation is released only when its read
endpoint reports HUP. Linux [pipe(7)](https://man7.org/linux/man-pages/man7/pipe.7.html)
ties EOF to closure of every writer. Duplicated, inherited, and queued SCM_RIGHTS
references count toward that lifetime. No guessed PID or expiry timer is used.
`abandonIfUnreferenced` drops its snapshot outside its native mutex.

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
5. **Track completion per reservation.** The existing process-wide semaphore can
   wake the wrong parent thread during concurrent forks. Store issuer identity and
   completion independently of the moved snapshot. Parent completion waits must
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
An in-flight fork can legitimately linearize before another thread's credential
drop; its private snapshot remains scoped to that unfinished call. This is why
the parent must not hold a blanket credential/RPC freeze until child registration.

## Validation

The normal CTest suite discovers `darlingserver_fork_reservation` and
`darlingserver_fork_snapshot`. The same real sources run through:

```sh
tests/run-host.sh fork_reservation
tests/run-host.sh fork_snapshot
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

These host results are not guest activation results. Before activation, add and
run guest contracts for normal/failed/concurrent fork, parent death before and
after native fork, child death during check-in, interrupted waits, failed replies,
exec and permanent-drop descriptor closure, privilege/taint inheritance, replay,
and registration collision. They must also verify that native host IDs never
change. Use the source-tree SDK and existing bounded guest runner.
