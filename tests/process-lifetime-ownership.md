# Ordinary Process registration ownership

The Call factory owns an extracted process-lifetime descriptor in `FD`
before preparing a Process. It transfers that owner by value into the ordinary
Process constructor. The constructor guards either the supplied
descriptor or the newly opened pidfd in a local `FD`, then moves it into the
shared owner used by Process and its monitor.

This closes two allocation gaps: failure allocating the Process object after
Message extraction, and failure allocating the shared `FD` owner after a pidfd
was opened or a supplied descriptor was accepted. The by-value owner also remains
responsible if member initialization fails. Once `_pidfd` is constructed, its
normal member destruction continues to cover subsequent constructor exceptions.
No descriptor duplication, wire field, parent-selection rule or native-birth
authority is added. The constructor now stops after native descriptor ownership;
task initialization happens only after the shared Process owner exists.

## Initialization and publication

`Process::prepare` returns a move-only pending-registration guard. It allocates
the Process owner and a cleanup callable/node before acquiring any dtape task.
`Registry::registerIfAbsent` then allocates every missing slot in its three
indexes. Its new before-publication callback receives a reserved eternal ID,
initializes the Process task and fork-wait semaphore, and installs the monitor.
After that callback succeeds, publication consists only of scalar and shared
pointer assignments. Call commits its pending guard after Registry returns.

The reserved ID is assigned before `dtape_task_create` caches the identity.
An ID passed to initialization is consumed even when that initialization fails:
an unpublished task may remain alive during asynchronous cleanup. Failed map
allocations before initialization still consume no ID. Reentrant parent
lookups, `size` and `copyEntries` hide newly allocated empty slots, so they do
not expose a half-initialized Process. Exhaustion refuses before ID reuse.

Task and semaphore NULL returns now fail registration. A later initialization,
logging or monitor failure leaves the pending guard responsible for the task.
Rollback marks the unpublished Process dead, retains its shared context until
the actual `_dispose` callback, and posts the already prepared cleanup. Its
semaphore is destroyed before the owning task reference is released. Returning
from the cleanup callable does not destroy a Process if another dtape reference
still exists. Move assignment retires the previous pending owner; commit
disarms the pending guard's rollback responsibility. The following
[ordinary primary-release unit](ordinary-lifetime-ownership.md) keeps the prepared
job on the Process through publication for later death notification.

The exact selected parent task has a separate prepared release job, allocated
before retention. It retains the parent Process context and posts only after
the parent-state lock has unwound. This preserves the existing architecture,
image, group and task snapshot while removing the allocating cleanup deleter.

## Prepared kernel cleanup dispatch

Server startup prepares a permanent kernel microthread's shared owner, startup
callable, stack and reusable native WorkQueue slot before creating its dtape
thread. The owner becomes permanent immediately after successful creation.
That worker performs the existing `dtape_init_in_thread` bootstrap, reports
startup failure if necessary, and parks. Only then may ordinary registration
prepare cleanup work. Startup failure leaves admission unavailable and retains
any already-created callback context through process exit.

Posting transfers a unique intrusive job node under a brief native lock. It
does not allocate, create a worker, or wait for job completion. An empty queue
parks with that lock still held; `Thread::doWork` releases it after clearing
the running state. A concurrent post therefore cannot miss the wakeup. Both
direct posting and the usual `Thread::resume`/Server schedule path use the
preallocated WorkQueue slot. WorkQueue keeps a shared slot owner while queued,
coalesces repeated pending wakeups, and uses its existing permanent native
workers. The ordinary and inline drains also accept prepared work.

This lane is restricted to the current task-reference and semaphore cleanup
callbacks. Neither waits for another cleanup job; task references prevent
final task destruction while owning threads still exist. Lock contention can
suspend the cleanup microthread and resume through the same prepared slot.
General `kernelAsync` jobs retain their existing independent worker policy;
they are not moved to a fixed single-worker queue.

## Focused controls

```sh
SANITIZE=undefined sh tests/run-host.sh process_fork_architecture
SANITIZE=undefined sh tests/run-host.sh call_fork_checkin
ASAN_OPTIONS=detect_leaks=0 SANITIZE=address,undefined sh tests/run-host.sh process_fork_architecture
ASAN_OPTIONS=detect_leaks=0 SANITIZE=address,undefined sh tests/run-host.sh call_fork_checkin
SANITIZE=undefined sh tests/run-host.sh registry
SANITIZE=undefined sh tests/run-host.sh workqueue_prepared
SINGLE_THREADED=0 SANITIZE=undefined sh tests/run-host.sh workqueue_prepared
sh tests/run-host.sh kernel_cleanup
SINGLE_THREADED=0 sh tests/run-host.sh kernel_cleanup
SANITIZE=undefined sh tests/run-host.sh workqueue_inline
sh tests/run-host.sh microthread_migration
```

The existing fixtures execute the complete extracted production constructor,
pending-registration methods, initialization, disposal and Call factory. Their
descriptor ownership uses the actual `FD` class
and `src/utility.cpp`. Native pipes, native pidfds and allocation-failure
injection check failure before Process construction, failure allocating either
shared descriptor owner, successful transfer, later constructor failure, and
the existing monitor-registration failure path. Independent native pipe
endpoints remain open. Historical leaked descriptors are explicitly closed
after recording the failed assertion, so they cannot contaminate later checks.

The updated Process fixture covers **40 checks**, the Call fixture **17**, and
Registry **75**. Added controls exercise unavailable cleanup preparation,
NULL task/semaphore results, a later throwing operation, an extra dtape task
retain across rollback, identity reservation before creation, pending-owner
move/commit, monitor ordering and all map-slot allocation failures. Leak
detection is disabled for the recorded ownership sanitizer runs; native
descriptor counts and validity are checked explicitly.

The prior descriptor-only evidence against `32965c9c` remains historical. The
initialization controls compare the unchanged published `50b8925b` constructor
and Call factory with this implementation. The test fixture adapts only its
entry API for the older one-phase constructor; neither production body is
rewritten. Controls requiring the new pending-guard API run only on the new
source, separately from the common behavioral comparison.

`workqueue_prepared` compiles the actual WorkQueue header with native workers
and allocation denial. `kernel_cleanup` executes the actual cleanup startup,
prepare/post, Thread scheduler and resume bodies, the actual Server scheduling
bodies, actual WorkQueue, and the existing libsimple futex lock implementation.
It refuses every successive startup C++ allocation before dtape acquisition,
tests NULL creation and a throwing bootstrap, and denies C++ allocation across
successful startup, posting, queued ownership, lock suspension/resume and
reuse. dtape services, StackPool storage, logging and surrounding Process/Call
layouts are stand-ins. It does not test production StackPool mmap/guard-page
behavior, real XNU task teardown, or all possible C allocation failures. Like
the existing migration fixture it uses optimized native ucontext scheduling;
the host driver enables UBSan, not ASan's separate fiber protocol.

## Remaining lifetime boundaries

The following [ordinary Thread registration increment](thread-lifetime-ownership.md)
adds its own two-phase owner and cleanup transaction for the native thread and
four semaphores. A live unregistered thread continues to trigger the destructor
invariant. Failed registration retains its C++ context until actual native
disposal; Process-list retirement compares ownership and tolerates a successor
that has already retired. Kernel bootstrap registration remains separate.

The following [general async ownership unit](kernel-async-ownership.md) removes
allocating callable copies after acceptance and stages worker ownership before
native acquisition. The subsequent [fork-snapshot lifetime unit](fork-snapshot-lifetime.md)
adds prepared disposal for captured task references. The subsequent
[ordinary primary-release unit](ordinary-lifetime-ownership.md) preserves that
prepared ownership through normal Process and Thread death. Ordinary active-call
wakes and Process-owned channel destruction retain separate allocation limits.
General callbacks are not routed onto the
narrow cleanup lane. Actual guest execution and authenticated native
fork-birth/first-operation guarantees remain unqualified.
