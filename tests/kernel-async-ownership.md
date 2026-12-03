# General kernel work admission and retirement

`Thread::kernelAsync` now has a strong admission boundary: if submission throws,
the callback has not been accepted and will not execute later. A successful
submission transfers the callable into one runner's preallocated work slot.
It does not copy the callable or allocate a queue node after acceptance.

## Preparation, handoff and independent workers

An idle runner is removed from the idle list under the admission lock before
receiving work. It cannot be counted as available for a second outstanding job.
If no runner is idle, admission prepares the shared Thread owner, runner state,
kernel release job, stack, native WorkQueue slot and weak startup callable before
creating the dtape thread. A NULL native result throws `ENOMEM`. Any earlier
allocation failure releases ordinary C++ and stack state after releasing the
admission lock. Preparation before cleanup-worker readiness throws `EAGAIN`;
an empty callable throws `std::invalid_argument` before admission.

Only non-allocating ownership assignments, callable moves and a prepared wake
remain after successful native creation. The transfer into `runner->work`,
while holding the admission lock, accepts the callback. The prepared wake occurs
after unlocking. Moving the caller's `std::function` does not invoke its target's
copy constructor; allocation needed to construct the caller's original function
is outside acceptance and can still fail normally.

The existing dynamic worker policy remains: up to ten runners become permanent;
when all are busy, additional temporary runners accept work and retire after
that job. General jobs can suspend and depend on other general jobs. They are
not moved to the single cleanup lane. The old allocating callable queue and
global work semaphore are replaced by direct assignment to a selected runner.
No ordering guarantee beyond each accepted callback executing once is added.

A permanent runner moves its callable out under the admission lock, executes
it after unlocking and destroys its captures outside that lock. Capture
destruction may itself submit work. Once ready for reuse, the runner publishes
its idle entry and suspends with the same libsimple lock. `Thread::doWork`
releases that lock only after the microthread has parked. A concurrent submitter
therefore cannot lose the wake or schedule the runner before parking finishes.
Native WorkQueue scheduling uses the already prepared slot on startup and
subsequent resume.

WorkQueue alternates its prepared and ordinary lanes while both contain work,
preserving FIFO within each lane. A prepared callback that reposts itself cannot
keep an already queued ordinary Thread from making progress. Selecting the
prepared lane still requires no ordinary queue node or allocation.

The kernel bootstrap constructor and native thread-creation hook are unchanged.
The general runner uses the existing resource-free kernel constructor for its
own staged preparation. Ordinary client registration, native thread discovery,
credentials, saved-ID rules and parent selection are unchanged by this unit.

## Exact ownership and teardown

A successfully created runner establishes its Thread self-reference before
publication. The Thread retains runner state, whose prepared WorkQueue slot
also owns the Thread. This deliberate native-lifetime ownership remains until
the native object's exact final disposal; it is not a permanent startup-closure
capture. The startup callable holds only a weak Thread reference and moves its
temporary strong owner into the runner function.

A temporary runner clears the completed work, runner local and Thread local
before calling the nonreturning `terminate()`. It uses a raw pointer at that
point, protected by the native self-reference and scheduler owner, so neither a
bound startup argument nor a temporary `currentThread()` shared pointer is
abandoned on its suspended stack.

The async runner's `_scheduleRelease` transfers the release job prepared before
native creation onto the narrow cleanup lane. It neither allocates another
general runner nor releases the native object on the wrong execution context.
The cleanup job only releases this native reference. If another native owner
still exists, the Thread pointer, callback context and scheduling ownership stay
alive. On the final matching `_dispose`, the native pointer is cleared and both
the Thread self-reference and runner state move into local owners. Their final
destruction occurs outside the Thread lock. A predecessor callback still cannot
retire a different current native object.

Permanent runners and the cleanup worker retain process lifetime, as before.
This unit does not add a server-shutdown protocol.

The production StackPool reserves cache capacity before acquiring its initial
mappings and unmaps an excess stack when the cache is already full. Returning
the ninth stack to a cache of eight, or any stack to a zero-sized cache, no
longer grows a vector during retirement. Cache entries use the reserved storage.
Native mapping and guard-page failure contracts remain separate work.

Optional Thread lifecycle diagnostics catch stream-construction and formatting
failures, including admission rollback, death, disposal and destruction. The
general runner's scheduler deferral and duplicate-dispatch diagnostics also
cannot interrupt the state transition. `Log::Stream` catches failures from its
implicit destructor flush; an explicit flush can still throw to its caller
without a second exception during destruction. Diagnostics may be dropped when
formatting or allocation fails. Successful allocation by logging is never a
prerequisite for the tested admission rollback or runner retirement paths.

## Exceptions and synchronous callers

An exception from accepted general async work is caught at the runner and calls
`std::terminate`. It cannot unwind across a ucontext boundary and is not silently
discarded. Callers needing exception delivery use `kernelSync` from a native
thread. Its wrapper catches the original exception, publishes completion under
the condition-variable mutex, notifies while still holding that mutex, and
rethrows on that caller. Notification must finish before the caller can observe
completion and destroy its stack condition variable. The public C++
[condition-variable contract](https://eel.is/c++draft/thread.condition.condvar)
permits a predicate wait to finish without blocking or after a spurious wake;
publication of the predicate alone does not keep the notifier's state alive.

`kernelSync` explicitly refuses a microthread caller before dispatch. Blocking
its native worker on a native condition variable could prevent the queued work
from executing. A repository-wide source search found only the declaration and
definition of `kernelSync`, with no production call sites requiring migration.
The old startup use was already replaced by the independent cleanup bootstrap.

## Controls and historical comparison

```sh
sh tests/run-host.sh kernel_async
SINGLE_THREADED=0 sh tests/run-host.sh kernel_async
sh tests/run-host.sh kernel_cleanup
ASAN_OPTIONS=detect_leaks=0 SANITIZE=address,undefined sh tests/run-host.sh thread_registration
ASAN_OPTIONS=detect_leaks=0 sh tests/run-host.sh stack_pool
ASAN_OPTIONS=detect_leaks=0 sh tests/run-host.sh logging
ASAN_OPTIONS=detect_leaks=0 sh tests/run-host.sh workqueue_prepared
```

The new `darlingserver_kernel_async` CTest and standalone driver compile whole
production bodies: async admission/runner/sync, cleanup startup/post, the actual
Thread scheduler, suspend/resume, termination, death notification, disposal,
destructor and Server scheduling. WorkQueue and the libsimple futex lock are
the production implementations. dtape services, logging, StackPool storage,
Process/Call layouts and the unused registry route are explicit stand-ins.
The historical semaphore service parks and wakes the same actual microthreads;
it is not used by the new dispatcher.

The fixture uses optimized native ucontext switching with UBSan. Like the
existing scheduler control, it does not use ASan's separate fiber protocol.
Sixteen controls cover:

- Every successive C++ admission allocation (17 distinct refusals), with no
  native acquisition, no execution of rejected work, released stack/owners,
  and a successful retry.
- NULL native creation and retry; complete C++ allocation denial after native
  creation through accepted startup and idle reuse.
- A callable that throws on any subsequent copy, and a last capture destructor
  that submits new work.
- A suspended job that depends on another job, and 100 uniquely identified
  submissions from four concurrent native producers.
- Twelve simultaneously parked general workers: ten permanent and two
  temporary. Retirement occurs with all C++ allocations denied. An extra native
  retain keeps one temporary owner alive until a later kernel-context release;
  both temporary Thread owners and stacks then retire exactly once.
- The same rollback and temporary-retirement paths with diagnostic stream
  construction and formatting failures injected independently.
- A deterministic completion-lifetime control that compiles the exact
  `kernelSync` body with synchronization stand-ins. The historical notifier is
  paused after unlocking; the caller is allowed to observe completion and
  destroy the condition state. The control records that ordering and exits
  before the old body would invoke `notify_all` on the destroyed object. The
  fixed body completes notification before the pause can occur. This models
  an allowed predicate/spurious-wake schedule without deliberately invoking UB.
- Synchronous exception propagation and subsequent work, native-only sync
  refusal, explicit async fatal exception handling, and empty-work refusal.

The identical fixture compiles against server
`f438fce97030a159570f04374c728dbf2ecfd498`. The baseline results are behavioral,
not missing-API compilation errors. Its existing dependent-job and concurrent
submission behavior remains part of the comparison. New readiness, native-only
sync and empty-work guards are identified separately from the common
allocation, ownership, copy and exception controls in the
[baseline receipt](kernel-async-baseline.json). Child processes bound deliberate
deadlock/fatal controls; an abnormal exit is preserved as a failed observation.

The final fixture passes **16/16 controls** in both native WorkQueue
configurations. Against the exact baseline it runs **16 controls with twelve
failures**. Eleven common behavioral controls have seven failures; the three
newly explicit readiness, caller-context and empty-work guards all fail. The
two combined diagnostic-failure lifecycle controls also fail on that baseline;
because their setup additionally requires the new NULL-creation rollback,
they are reported as component coverage rather than isolated historical
logging discriminators. The previous 13-control receipt/logs are retained as
superseded evidence from before these review corrections.

Separate controls link or include the actual production implementations:

| Control | Current | Exact baseline | Observation |
| --- | --- | --- | --- |
| StackPool, capacities 0/1/8, guards off/on | 6/6 | 0/6 | All allocations denied during return/reuse; excess mapping is unmapped |
| Logging, existing ten checks plus two flush failures | 12/12 | 10/12 | Implicit flush survives; explicit failure does not double-throw |
| Prepared WorkQueue, single native worker | 9/9 | 8/9 | Queued ordinary work runs before a self-reposting chain can monopolize the worker |
| Prepared WorkQueue, multiple native workers | 7/7 | Not used as deterministic starvation evidence | Existing ownership/coalescing controls |

The bounded queue discriminator records 10,000 prepared callbacks before the
ordinary item on the old policy and zero on the corrected policy. The old
control ends its chain at the explicit cap, so a failed observation cannot
leave an unbounded worker loop. The direct StackPool control checks actual
native mappings with `mincore`; the logging control compiles `src/logging.cpp`
and contains native-child fatal exits. These remove those two stand-in limits
for the specific reviewed behaviors, while the async fixture itself retains
its stated stand-ins.

The existing cleanup fixture passes **6/6** in both worker configurations,
and ordinary Thread registration passes **35/35** under ASan/UBSan with leak
scanning disabled. The inline queue regression also passes. The actual CMake
entries for the async, cleanup, registration, pool, logging, prepared queue
and inline queue targets build and pass **7/7 CTests**. The complete production `thread.cpp` and
`call.cpp` also pass bounded GCC syntax checks using real headers and freshly
generated RPC and RT-signal headers. These are component and syntax results,
not a full server build or guest-runtime qualification.

## Remaining callers and limits

Strong admission does not make every caller able to tolerate submission
failure. This unit changes async runner retirement to its already prepared
cleanup job. The subsequent
[ordinary primary-release unit](ordinary-lifetime-ownership.md) prepares ordinary
Process and Thread reference/semaphore release before native acquisition and
retains that ownership through publication. Ordinary active-call wakes and
Process-owned channel destruction still have independent allocation limits.
It does not route arbitrary waiting jobs onto the cleanup lane.
The subsequent [fork-snapshot lifetime unit](fork-snapshot-lifetime.md) prepares
its retained-task release before acquisition and removes that remaining
snapshot-deleter submission.

The host controls do not validate real XNU teardown, native C allocation
failures, arbitrary callback internals, full guest fork/exec delivery or
package installation. StackPool native `mmap`/`munmap` errors, partial prefill
cleanup, guard-page `mprotect` failures and size validation remain outside this
cache-capacity correction. The pool has process-lifetime use; child isolation
reclaims cached mappings in its control and does not establish a new pool
destruction contract. No full CI, guest run,
upstream communication or privileged host mutation was performed here.

Provenance: this work follows the project's existing ownership, scheduler,
prepared cleanup and WorkQueue interfaces, plus the public C++
condition-variable contract linked above. No external implementation,
restricted Apple material, disassembly, new platform quirk or new dependency
informed the change.
