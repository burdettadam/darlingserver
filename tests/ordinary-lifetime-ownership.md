# Ordinary Process and Thread primary release

Historical unit note: the primary-release results and limits below describe the
published 24af unit. The later [scoped impersonation admission
unit](impersonation-admission.md) addresses fresh native borrowing and owned
reservation wakes, with separate exact-baseline evidence. Ordinary active-call
wake allocation and broad channel teardown limits remain.

Ordinary registration now retains its prepared primary-release job through
successful publication. Process death and safe Thread retirement can therefore
release their native references and semaphores without submitting another general
kernel job. This extends the existing two-phase registration and narrow cleanup
service; it does not change credentials, native thread discovery, parent selection
or the kernel bootstrap constructors.

## Ownership before publication

`Process::prepare` and `Thread::prepare` install the release node on the new object
before acquiring any native task, thread or semaphore. The callback captures a
weak owner. A pending guard owns the object during initialization, so the stored
callback does not form a self-cycle before native acquisition.

Rollback or death establishes the strong self-reference under the same object
lock that selects and transfers the cleanup node. The cleanup service then owns
that exact node. Its callback takes a temporary strong owner, exchanges semaphore
fields under the object lock, destroys those semaphores outside the lock and
releases the primary native reference in a kernel microthread. An independent
native retain keeps the callback context alive until the matching final
`_dispose`. Exact-pointer disposal clears the native field and moves final owners
out of the lock before their destruction.

`PendingRegistration::commit` records successful initialization rather than
rechecking current native pointers. Registry publication, and the Process monitor
installed in its before-publication callback, precede this caller-side commit.
Death can already have destroyed the semaphores or completed native disposal
before commit executes. A completed initialization remains committable in that
schedule. An abandoned guard cannot post a second release after death has taken
responsibility. For a Thread with an active call, rollback also leaves the
already-dead Thread's still-pending release job alone.

## Death ordering and error propagation

Process death marks the state and transfers the weak Thread map, owned channel
map and pending exec state into local teardown ownership under the Process lock.
Swapping these maps does not allocate. Thread insertion checks the Process dead
state while holding that same lock and refuses with `ESRCH` before publishing a
new map entry. Existing Thread destruction already tolerates a missing or replaced
weak slot. Exec and S2C selection check Process death before using the live map;
this change does not give a dead Process another registration path.

Owned channels retire outside the Process lock. The existing subsequent order is
preserved: IOSurface retirement, `NOTE_EXIT` notification, native task dying,
Thread death notification, task primary-release submission and Registry removal.
The first catchable failure from those operations is saved while the remaining
primary cleanup and Registry removal are attempted, then rethrown. Optional
Process lifecycle diagnostics cannot prevent ownership retirement.

Thread death similarly publishes its self-reference under its lock. With no
active call it requests transfer of the prepared primary-release node. Repeated
notifications and repeated release requests cannot consume another native retain.
An active call instead uses the existing resume path. If that wake throws, native
state and the prepared node remain owned; this unit supplies no automatic retry.
Only later call completion may make release safe. The existing bootstrap fallback
still uses general kernel submission.

### Completing admitted native uses before release

The Thread also marks native death notification pending before dropping its
lock. Release-node transfer is deferred while that notification is pending or
the Thread is still running. The repository's native entering, exiting and dying
wrappers do not retain the native object. In particular, an active call can be
cleared before the scheduler has called native exiting; the absence of an active
call alone does not prove that native use has ended.

Notification completion retries a deferred release outside the lock. `doWork`
also retries after native exiting and clearing its running state, including when
death notification already set terminating. An impersonation already in progress
at death similarly retries after it clears the target's running state. Its
ordinary undefer/wake error is rethrown after the now-safe primary release is
attempted outside the target lock. A posted-state guard prevents these completion
paths from submitting twice. The bootstrap fallback restores deferred ownership
if general submission rejects before acceptance.

These gates cover the native uses already admitted when death begins. They do
not establish a safe admission protocol for an arbitrary later native borrower.

## Focused controls and historical evidence

```sh
SANITIZE=undefined sh tests/run-host.sh ordinary_lifetime
sh tests/run-host.sh ordinary_lifetime_scheduler
SANITIZE=undefined sh tests/run-host.sh thread_registration
SANITIZE=undefined sh tests/run-host.sh process_fork_architecture
sh tests/run-exec-attempts.sh
sh tests/run-host.sh kernel_async
```

`darlingserver_ordinary_lifetime` compiles the actual complete Process and Thread
preparation, pending guards, death, disposal, destructor and primary-release
bodies, plus actual Thread initialization and Process-list registration. It uses
the production Registry template and PreparedKernelWork layout. Native resource
creation/reference accounting, Process initialization, Thread identity
construction, event delivery, ordinary resume and prepared dispatch are explicit
stand-ins. The controlled notification is delivered after actual Registry
publication and before commit; it does not execute the native Server monitor.
No tested production body is rewritten or copied into a substitute implementation.

The nine bounded child-process controls cover:

- Normal two-Thread Process death with all C++ allocations denied, general
  submission refused and logging failure; exact primary-reference counts,
  independent task/thread retains, event ordering and destruction outside locks.
- A thrown `NOTE_EXIT` delivery error that is rethrown after native dying,
  primary cleanup and Registry removal have been attempted.
- A failed active-call wake, with native ownership preserved until explicitly
  modeled call completion; rollback after published death cannot release early.
- Both Process and Thread death before pending commit, followed either by
  successful commit after resource retirement or pending rollback. An extra
  native retain cannot be consumed by a second primary release.
- Process death during Thread initialization before Process-list insertion,
  which must refuse insertion and clean up the acquired Thread resources.

Current production passes **9/9**. The identical final fixture compiles against
server `c3de65d0e30487cfefd2e8cd335cd21734134348` and reports **9 failures**,
including two explicit historical terminate exits at commit. Eight controls are
ownership/error-propagation comparisons; the final dead-Process admission check
also pins the newly explicit refusal. Historical primary-count failures stop
before the fixture attempts another independent-reference release.

The first new-fixture builds failed because its Registry function declarations
incorrectly added internal linkage to existing external declarations. Those logs
are preserved and are not behavioral evidence. The earlier eight-control run is
also retained; two of its historical cases continued past a detected double
primary release into the fixture's native-accounting abort. The final fixture
stops at that detected failure and adds the active-call rollback check.

Independent review then identified the pending-native-notification and running
scheduler windows above. The original frozen candidate passed the nine Registry
and Process controls but did not cover those orderings. Its exact production
Thread and Process files are retained separately, verified against the original
frozen manifest's hashes.

The added `darlingserver_ordinary_lifetime_scheduler` control compiles complete
production scheduler, continuation, resume, death, disposal, release and
impersonation bodies. It drives native ucontext execution and compiles the real
libsimple lock implementation. Fixed prepared/general dispatch queues, native
reference primitives, ordinary Server scheduling, logging and StackPool storage
are explicit seams. Native creation and a reference-only prepared job are
fixture setup; ordinary preparation and semaphore ownership remain covered by
the first driver. The post-deactivation state is modeled by a running
continuation with no active Call; actual Call deactivation is not included.

Six deterministic controls drain the fixed queues inside the native-dying hook,
while the actual scheduler is still running, and after impersonation exit.
They cover the dying-pointer ordering, native exit before final release, the
same scheduler retirement with every C++ allocation denied, impersonation exit
with and without an ordinary wake refusal, and bootstrap fallback refusal plus
single-submission retry. A historical scheduler case stops before returning to
a native pointer whose reference has already been consumed. All **6/6** pass
on the corrected source; all six fail both c3de and the exact earlier frozen
candidate. These are source-body behavioral comparisons, not compilation failures
or timing-based assertions. They do not qualify the real WorkQueue or native
allocator through these new seams; the earlier queue and cleanup controls retain
their separate scope.
The impersonation-with-wake-refusal baseline fails first on premature release;
that row is combined ownership/error coverage, not an isolated historical
undefer-exception discriminator.

The existing exec fixture initially failed to compile exact c3de because its
stand-in Thread lacked the already-published async runner member used by
`_dispose`. The adapted fixture passes all **146 original assertions** against
c3de and current production. Likewise the adapted Thread registration fixture
preserves **35/35**, and Process registration **40/40**, on both sources. This
fixture correction is distinct from a production regression or reproduction.

The [machine-readable receipt](ordinary-lifetime-baseline.json) records source
hashes, exact baseline provenance, first failures, focused CTest results and full
production `thread.cpp`, `process.cpp` and `call.cpp` syntax checks. The initial
Process syntax attempt lacked the existing `cs_blobs.h` include directory; the
successful check uses the established Call syntax command's public-header search
paths. Only the previously established GCC attribute-warning exception is used.

## Explicit remaining limits

The controls establish host component behavior, not a linked server, real XNU
disposal, actual monitor scheduling, guest fork/exec, package installation or
native allocator qualification. Existing complete-body fixtures cover their
listed surrounding components separately.

Ordinary active-call wakes still allocate through the ordinary WorkQueue route.
A failed wake deliberately retains the context and can leave it alive until
some independent completion occurs. Prepared ordinary wake slots are a separate
follow-on. A native task selected during Thread birth can still race Process
death or exec replacement before acquisition; the dead Process insertion guard
does not establish a complete native-birth transaction.

Fresh impersonation admission also remains separate: `impersonate` can still
select a target after death or primary-release submission, because it does not
reject that state after `_deferLocked`. The new exit trigger covers an
impersonation already admitted before death. Changing admission and the failure
contract of its channel callers requires its own matched controls; this unit
does not claim arbitrary future native borrows are safe.

Process-owned Mach-port channel destruction still submits general async work,
and process-event/`NOTE_EXIT` delivery can allocate event storage. Shared-pointer
destruction can terminate on a throwing channel destructor, before an enclosing
catch can recover. Moving these owners outside the Process lock removes that
lock from their teardown; it does not make those paths allocation-free. No
libkqueue behavior or held native StackPool failure work is changed here.

Provenance: this unit follows the repository's existing two-phase registration,
Registry, native disposal and prepared cleanup ownership contracts. It uses no
external implementation, restricted Apple material, disassembly, new dependency
or inferred macOS behavioral quirk.
