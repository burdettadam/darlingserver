# Blocking work beside the call loop

Run `CXX=clang++ tests/run-host.sh blocking_offload`, or build and run
`darlingserver_blocking_offload` with CTest.

The test compiles `Thread::runBlocking()`, `Thread::submitBlocking()` and the scheduler, suspension and
resumption functions from `src/thread.cpp`, with the real work queue from
`internal-include/darlingserver/workers.hpp`. One thread stands in for the
server's main loop and runs each call inline when the queue is idle, as
`Server::start()` does. The calls and native stack allocator are stand-ins;
the latter poisons and reuses freed stack addresses. The Thread-owned wait
list and completion owner come from the actual `blocking-work.hpp` header.

It checks that:

- fast calls arriving while another call does 400 ms of blocking work finish
  within 100 ms of their arrival (with the work done in the call, the first of
  them waits about 400 ms);
- the work's results, and what it throws, come back to the call, and outside a
  microthread the work runs in place;
- an interrupt_enter handled while the call waits for its work resumes the
  call, which goes back to waiting, and the call and then the interrupt finish
  once the work is done;
- blocking work of another call runs while earlier blocking work can't finish
  (with one blocking worker, as before, it waited for the earlier work).
- each allocation in prepared admission can fail before the blocking callable
  is accepted, and an accepted operation's completion and prepared wake run
  while C++ allocation is denied;
- the returned completion owner retains moved result captures until the caller
  copies them, without leaving an owning result on the suspended stack;
- discarding a stack retires the complete Work allocation, its callable and
  its retained exception, releasing result captures outside the Thread lock;
- a late completion never wakes an unrelated replacement suspension, and
  cannot detach a replacement wait merely because its stack reused the old
  stack's address;
- typed synchronous, queued and running callbacks enroll once in their
  cancellation domain and every ancestor, and finish only when the callback
  returns or throws, even if cancellation is ignored or its stack is retired;
- a refused child enrollment rolls back its ancestor reservations, and an
  idle permanent seal rejects later enrollment in that domain or any of its
  descendants, without sealing siblings;
- explicit sealed refusal retains its uninvoked callable in ordinary in-place,
  interrupt-disabled and prepared offload paths, with no accepted-list change,
  suspension or posted wake; its prepared Thread owner is released before the
  outcome returns, and captures are released outside the Thread lock;
- successful submission transfers actual results into a completion owner,
  consumed outcomes cannot produce an empty completion, and callback exceptions
  still propagate in both in-place and scheduled execution;
- a constructed exhausted outcome retains uninvoked captures and preserves the
  existing overflow exception; this checks conversion only, without fabricating
  domain activity or exercising the unreachable-in-this-fixture count limit;
- actual native threads race synchronous callback admission against an idle
  seal, yielding either an accepted callback that keeps the seal from
  succeeding or an explicit refusal before callback invocation.

Accepted waits are owned by their Thread outside its microthread stacks and
are detached by exact stack-disposal hooks. A worker completion retires only
its own wait identity. A dead Thread can still finish an already accepted
active call until native release; the completion check therefore uses the
attached origin and native release/context state, rather than death alone.

The allocation sweep starts after both work queues have been initialized.
It covers prepared admission, completion and wake, not first-use native worker
bootstrap failure. `SINGLE_THREADED=0` exercises the same controls with multiple
workers. These are local host controls, not guest-runtime qualification.

## Callback activity and its limits

`BlockingCancellationDomain::activity()` reads an outstanding count and its
local permanent seal coherently. The packed atomic also arbitrates admission
against `trySealIdle()`: observing zero alone does not close admission.
Enrollment reserves ancestors first and rolls them back if a child refuses.
Those temporary reservations can conservatively keep an ancestor busy even
before a callback is accepted. Completion releases the child and then its
ancestors. Cancellation requests are independent of both transitions. A
successful seal is idempotent, cannot be reopened, does not wait, and does not
cancel work.

The count covers explicitly enrolled callbacks in that domain's lineage,
including those temporary admission reservations. It can become idle before
the Thread publishes its completed execution state, removes its accepted-list
entry or posts the wake. Captures can remain alive in the returned completion
owner after the count reaches zero. Accordingly, neither an idle observation
nor a seal authorizes native object destruction, result publication or image
replacement. A successor admission child does not by itself account for
callbacks retained by an older epoch. The Process's stable image parent now
aggregates enrolled callbacks from all of that image's sibling admission
epochs, including callbacks retained across canceled checkouts. Separate
attempt/Bind domains and unenrolled native work remain outside that parent.

Typed in-place execution participates in the same accounting. Legacy
in-place calls have no domain; null-domain offloads retain their existing
behavior. Pre-admission allocation and origin validation failures add no
activity.

`Thread::submitBlocking()` returns a move-only `BlockingSubmission` after the
callback returns, or after sealed/exhausted domain refusal before invocation.
The refused outcome retains the callable and control while its caller rechecks
authoritative operation/image state. Only a completed outcome permits reading
callback results; `completion()` transfers that owner. The owner must be
released before another microthread suspension. Domain refusal neither queues
nor registers work, and its unsubmitted queue/wake owners are released outside
the Thread lock. Cancellation remains separate from admission and completion.

The existing `runBlocking()` interface still throws on domain refusal through
`completion()`: sealed domains produce the existing `logic_error`, exhausted
domains the existing `overflow_error`. Converted callers with a still-current
selection use the same path because no guest error has been established for
that refusal. Allocation, origin/stack validation, Thread identifier exhaustion
and callback exceptions continue to throw; they are not submission outcomes.
There is currently no production caller of `trySealIdle()` and no exec protocol
that uses it to claim image-wide quiescence.

`BENCH="<seconds> [calls]"` also prints the latency of fast calls arriving
every millisecond during a slow call of that many seconds, with the work done
in the call and through `runBlocking()`.

Like `microthread_migration`, it runs without sanitizers, because it switches
real stacks.
