# Scoped native Thread admission

The server's three MachPort operations now borrow a Thread through
`Thread::withImpersonation`. The scope refuses a dead Thread, a Thread whose
primary release has been submitted, or a Thread whose exact native object has
already been disposed. The previous paired `impersonate` calls did not perform
those checks and could select a C++ object after its native reference had gone.
Keeping the C++ object alone did not establish permission to use that native
object. This is an internal server lifetime contract; it introduces no Apple API
or guest wire layout.

## Admission, waiting and nested contexts

The caller must be the current microthread. A null target, self target, empty
operation or noncurrent caller returns `EINVAL`. Terminal targets return `ESRCH`.
Admission observes these states while holding the same Thread lock used by
death and primary-release submission, both before preparation and after it.

A scope owns a reservation independently of the public `defer` state. Reserving
prevents a new scheduler invocation from starting the target. A reservation may
still be waiting for an already-running native use to finish; it does not yet
own the target's running bit. The wait predicate includes death, release
submission and final disposal, and those transitions notify waiters. Cancellation
retires only that scope's reservation. It cannot clear another host's or another
borrower's running state. The admitted scope alone sets and later clears that
state, then retries any deferred primary release outside the target lock.
Successful new admission also notifies existing `waitUntilRunning` observers
after releasing that lock and before invoking the operation.

The previous admitted context stays owned throughout a nested operation. A
nested scope restores it by assignment, without trying to acquire it again after
it may have died. Reusing the same target, including an ancestor of a deeper
scope, uses the existing reservation. A nested request for a different running
target returns `EAGAIN` rather than waiting while retaining its previous target.
This gives the three existing callers a bounded failure outcome and avoids a
cycle of nested borrowers waiting for one another. The initial outer admission
may still wait on a native condition variable, as the earlier API did.

The callback's catchable failures become a status after scope cleanup:
`std::bad_alloc` becomes `ENOMEM`, a positive `std::system_error` value is
preserved, and other exceptions become `EIO`. The internal callback must return
normally or throw; the contract does not cover a callback that escapes its C++
stack with an unrelated nonlocal transfer. Native synchronization primitive
failure during final cleanup is a fatal boundary, not a recoverable allocation
refusal. Construction of a caller's `std::function` precedes this core API;
the MachPort helper places that conversion inside its own catch boundary.

## Prepared wake ownership

Before taking a new reservation, admission allocates its wake-state owner and
a real `WorkQueue::PreparedItem`, including its shared-pointer control block.
Refusal at any of these three C++ allocation points leaves the reservation,
running state and previous context untouched. `Server::prepareThreadWake` does
not replace the Thread's permanent `_preparedSchedule` route.

When a scheduler request reaches a reserved Thread, `doWork` records pending
work. The final reservation either transfers that pending indication to an
existing public deferral or posts its prepared wake. Both operations avoid a
new ordinary queue node, callback copy or native worker allocation. The external
owner of a public deferral remains responsible for `undefer`; admission does not
consume or clear that state.

Cancellation can finish while an older host still runs the target. Posting at
that point would allow a queue worker to discard the wake as an attempted
concurrent run. The pending indication and prepared slot therefore remain owned
until that host's actual `doWork` exit makes posting possible. An actual scheduler
admission clears the slot; exact native disposal also detaches it outside the
lock. With no pending work, the last scope detaches the slot immediately outside
the lock. The temporary Thread-to-slot-to-Thread ownership has those explicit
retirement paths and does not survive final cleanup. The scheduler caller holds
the Thread while clearing a reference-only slot inside `doWork`, so that reset
cannot release its last C++ owner under the Thread lock.

An older queue item may still own the Thread after exact native disposal while
a canceled waiter has not yet retired its reservation. `doWork` discards that
item when primary release has already been submitted or the native pointer is
absent, before it can recreate pending work without a wake slot. It does not use
the dead flag alone for this decision: a dead Thread's active call may still
need to finish before primary release is safe.

These wakes cover only work parked by the new reservation. The ordinary
active-call resume path, generic public `undefer` route, kernel bootstrap and
general async job policy retain their previously documented contracts.

## MachPort caller outcomes

`kqchanMachPortWithThread` verifies the registry-selected Thread belongs to the
channel's live Process object, obtains the current microthread and invokes the
scope. The same-Process restriction already existed in inline processing and
now also applies to modify and read. Missing registry entries follow the same
refusal route. Both callable conversion and core preparation failures are
contained before they can escape into the general kernelAsync callback.

| Caller | Refused admission or scoped operation error | Preserved success behavior |
| --- | --- | --- |
| `_modify` | Reply header carries negative errno; native modification and the post-send event-check factory are not invoked on admission refusal. | Existing acknowledgement and post-send event check. |
| `_read` | Reply carries negative errno and a cleared kevent; its memory operation completes once and may reopen notifications. A pending detach acknowledgement follows completion. | Empty code, event data, armed MORE backpressure and vanished-event handling. |
| `_processInline` | Event stays unprocessed with no MORE or partial kevent data; `_lastArming` is unchanged, and the memory operation completes once. | Shared sequence protocol, arming consumption, wanted handling, none/processed events and MORE behavior. |

An operation that throws after changing native state is not rolled back by this
scope. The exception controls establish native ownership and output cleanup,
not transactional semantics for arbitrary native callbacks.

Message/reply allocation, outbox insertion and later notification dispatch
remain separate fallible boundaries. In particular, `_read` increments its memory
operation before general kernelAsync submission, and a submission refusal is
not repaired by this change. Reply/outbox failure after acceptance can likewise
prevent channel completion and remains subject to the general async fatal policy.
This unit does not claim allocation-free or nonthrowing channel teardown.

## Controls and exact baseline

```sh
sh tests/run-host.sh impersonation_admission
SINGLE_THREADED=0 sh tests/run-host.sh impersonation_admission
SANITIZE=undefined sh tests/run-host.sh machport_admission
sh tests/run-host.sh ordinary_lifetime_scheduler
SANITIZE=undefined sh tests/run-host.sh ordinary_lifetime
SANITIZE=undefined sh tests/run-host.sh thread_registration
sh tests/run-exec-attempts.sh
```

`darlingserver_impersonation_admission` compiles complete production Thread
scope, scheduler, continuation, deferral, death, disposal and primary-release
bodies, as well as the Server scheduling/preparation bodies. The WorkQueue and
native mutex/condition-variable synchronization are real. Target scheduler
execution uses native ucontext. Borrower current-thread TLS is explicitly set by
the fixture; native Thread reference primitives, prepared cleanup dispatch,
Process/Call/Registry services, logging and StackPool storage are stand-ins.
Native acquisition is fixture setup, not a registration qualification.

Its **20/20** controls pass with both queue configurations. They cover fresh
terminal refusal, self/current requirements, same and ancestor reuse, nested
ownership through death, three exception classes, public deferral, a canceled
waiter while a native host keeps running, two competing waiters, nested
contention, all three preparation allocations, a prepared wake with every C++
allocation denied, a pending wake retained through cancellation until native
exit, and an extra independent native retain after primary release. Three further
controls cover an already-waiting running-state observer, an owned queue item
arriving after exact native disposal while cancellation is delayed, and retained
execution of a dead Thread's active-call continuation.

The identical driver compiles and runs the actual earlier paired-API bodies
from **`24af312792548551006c1666fb56f2e4a1174b6a`**. The final fixture reports
**2 passes and 18 failures**; its original 17-control run reported 17 failures
and is retained unchanged. The original running-state notification and the dead
active-call completion controls both pass on 24af.
The adapter only calls the old pair around the operation and catches at the
test boundary; it supplies no replacement cancellation or ownership algorithm.
Two cases reach the bounded child alarm because the old same-target or nested
wait does not complete. Invalid native-reference cases stop at the observed
accounting/selection failure before an invalid dereference. The three-allocation
row is **new architecture coverage**, not evidence of a baseline allocation bug:
the old path has zero such preparation allocations. The remaining rows compare
observable ownership, callback, liveness or context outcomes, not a missing-API
compilation failure.

Independent review found two gaps in the first unpublished candidate: it omitted
the old API's successful-admission notification, and a queued scheduler request
could recreate pending work after disposal had detached its prepared slot. The
exact candidate's 20 frozen files are preserved and verified against its original
manifest. The final fixture passes **18/20** on that candidate: the observer
control fails at its bounded wait, and the disposed-slot control reaches the
explicit terminate handler (exit 73). Both pass on the corrected source, while
the positive dead active-call control passes on all three sources.

The observer control enters the actual `waitUntilRunning` body before admission.
The disposal control uses real `condition_variable_any` with a test-only lock
adapter that delays external-lock reacquisition; it does not replace the actual
predicate or native wait. A fixture queue-entry gate holds an already-owned real
WorkQueue item before `doWork` until native exit and exact disposal have occurred.
These gates select a valid native scheduling order without adding a production
pause. The new terminate reproduction is attributed to the exact unpublished
candidate, not to a missing API or to a different failure on 24af.

`darlingserver_machport_admission` compiles the three complete production
MachPort callers, the new helper and the existing shared-memory and
memory-operation completion helpers. It uses the actual wire structures.
Thread admission is a controlled status/callback seam in this driver; the first
driver independently exercises its real implementation. Registry lookup,
Message/outbox storage, Process memory and native port operations are also
explicit seams. No Process-event or libkqueue body is included.

The caller driver passes **27/27**. Exact 24af passes **12/26** and fails 14;
the helper's new callable-conversion row is explicitly not applicable to that
revision. Its preserved rows include the existing inline same-Process/missing
target checks, successful modification, read and inline success/empty/MORE/
vanished handling, and already-consumed arming. Injected preparation statuses
are caller integration coverage; they are not native failure observations.

The adjusted existing fixtures preserve Thread registration **35/35**, ordinary
lifetime **9/9**, and exec **146/146** on both current and exact 24af sources.
The six scheduler controls still pass both versions. Their old API branch keeps
the historical generic-undefer wake-refusal assertion. The new API branch changes
that one row to require preservation of a separately owned public deferral while
the now-safe primary release is posted; a scoped reservation does not call that
generic undefer route. The admitted-before-death row uses the new scope with the
same primary-reference assertion. The other four scheduler rows are unchanged.
The published earlier evidence remains intact in
[ordinary-lifetime-baseline.json](ordinary-lifetime-baseline.json).

Actual CTest registration and execution passes **9/9** selected tests: the two
new drivers, registration, ordinary lifetime, scheduler, microthread migration,
kernel cleanup, kernel async and exec attempts. The machine-readable
[receipt](impersonation-admission-baseline.json) records exact source and fixture
hashes, baseline Git provenance, commands, logs and production syntax checks.

The initial default sanitizer attempts for MachPort and Thread registration hit
this host's LeakSanitizer fatal error under ptrace. Those raw logs are preserved;
the successful standalone comparisons use UBSan, and no ASan/leak qualification
is claimed. The first full Server syntax attempt omitted its existing generated
`DARLING_GUEST_METADATA_PATH` string. Supplying the production CMake definition
with the default install prefix resolves that environment omission. The only
warning exception in full production syntax is the previously established GCC
attribute warning exception.

## Remaining scope

This establishes host component behavior and source integration, not a linked
server, real native port/thread disposal, guest MachPort execution, package
installation or native allocator qualification. Existing Process/Thread birth
versus selected-task death/exec races, Process-owned channel destruction,
process-event/NOTE_EXIT delivery and ordinary active-call wake allocation remain
separate. Fatal native synchronization or mapping/guard/unmapping failures are
not converted into recoverable statuses. No libkqueue or held native StackPool
follow-on code is changed or qualified here.

Provenance: this unit follows the repository's existing native Thread use,
primary-release, public deferral, prepared WorkQueue and server MachPort wire
contracts. The user explicitly authorized the bounded development and the parent
review approved this scoped admission rule before implementation. No external
implementation, restricted Apple material, disassembly, new dependency or inferred
macOS behavioral quirk informed the implementation.
