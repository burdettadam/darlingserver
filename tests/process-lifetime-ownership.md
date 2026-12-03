# Ordinary registration descriptor ownership

The Call factory now owns an extracted process-lifetime descriptor in `FD`
before allocating a Process. It transfers that owner by value into the ordinary
Process constructor. The constructor immediately guards either the supplied
descriptor or the newly opened pidfd in a local `FD`, then moves it into the
shared owner used by Process and its monitor.

This closes two allocation gaps: failure allocating the Process object after
Message extraction, and failure allocating the shared `FD` owner after a pidfd
was opened or a supplied descriptor was accepted. The by-value owner also remains
responsible if member initialization fails. Once `_pidfd` is constructed, its
normal member destruction continues to cover subsequent constructor exceptions.
No descriptor duplication, wire field, parent-selection rule or native-birth
authority is added.

## Focused controls

```sh
SANITIZE=undefined sh tests/run-host.sh process_fork_architecture
SANITIZE=undefined sh tests/run-host.sh call_fork_checkin
ASAN_OPTIONS=detect_leaks=0 SANITIZE=address,undefined sh tests/run-host.sh process_fork_architecture
ASAN_OPTIONS=detect_leaks=0 SANITIZE=address,undefined sh tests/run-host.sh call_fork_checkin
```

The existing fixtures execute the complete extracted production constructor
and Call factory. Their descriptor ownership now uses the actual `FD` class
and `src/utility.cpp`. Native pipes, native pidfds and allocation-failure
injection check failure before Process construction, failure allocating either
shared descriptor owner, successful transfer, later constructor failure, and
the existing monitor-registration failure path. Independent native pipe
endpoints remain open. Historical leaked descriptors are explicitly closed
after recording the failed assertion, so they cannot contaminate later checks.

The updated constructor fixture passes **26 checks**, and the Call fixture
passes **12**, normally and with ASan/UBSan. Leak detection was disabled for the
recorded sanitizer runs; native descriptor counts and validity are checked
explicitly. The seven adjacent Call fixtures pass another **208 checks** with
UBSan after switching their shared fixture to the actual FD implementation.

The same updated fixtures against unchanged production bodies at
`32965c9cfba4bb11ce6ad562119355622b7e70fd` exit with status 1: the constructor
reports two failed ownership assertions and the Call factory reports one.
The host driver adapts only the fixture constructor declaration/argument to
the historical raw-int signature; it does not rewrite either production body.

These controls do not construct actual duct-tape tasks, qualify guest execution,
or establish native fork-birth and first-operation guarantees.

## Unpublished task initialization: next design boundary

Descriptor ownership is independent of the remaining task-construction issue.
The ordinary constructor supplies raw `this` to `dtape_task_create`; final task
release calls the server's task-context disposal hook and `Process::_dispose`.
A later throwing constructor therefore cannot safely queue task release while
allowing that Process context to be destroyed.

The smallest coherent next design has two prerequisites:

1. Allocate the shared Process owner before creating its task/semaphores, then
   perform a separate initialization step. Keep that owner through every
   unpublished-resource cleanup callback, and publish successful registration
   only when all required native objects exist. Preserve the existing parent
   snapshot and committed-state rules; do not infer new birth authority.
2. Prepare cleanup dispatch before acquiring resources that need a kernel
   microthread to release them. Enqueueing that prepared work must not allocate,
   create workers, drop its retained owner or wait while a native registry lock
   is held. A running cleanup worker must already be available, or startup must
   fail before accepting such resources.

The existing `Thread::kernelAsync` does not currently provide that second
contract: it copies a callable into a queue and may allocate/start a worker
while `kernelAsyncRunnerQueueLock` is held. An allocation exception can leave
the lock held, and merely calling this routine from a cleanup destructor does
not establish a reliable release path. A prepared cleanup job and an already
initialized worker path need their own bounded failure/ownership controls
before the two-phase Process change is enabled. Direct task release on the
native server loop or clearing a raw context without proving every callback
lifetime would be incomplete alternatives; neither is introduced here.
