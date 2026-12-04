# Blocking work beside the call loop

Run `CXX=clang++ tests/run-host.sh blocking_offload`, or build and run
`darlingserver_blocking_offload` with CTest.

The test compiles `Thread::runBlocking()` and the scheduler, suspension and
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
- each allocation in prepared admission can fail before the blocking callable
  is accepted, and an accepted operation's completion and prepared wake run
  while C++ allocation is denied;
- the returned completion owner retains moved result captures until the caller
  copies them, without leaving an owning result on the suspended stack;
- discarding a stack retires the complete Work allocation, its callable and
  its retained exception, releasing result captures outside the Thread lock;
- a late completion never wakes an unrelated replacement suspension, and
  cannot detach a replacement wait merely because its stack reused the old
  stack's address.

Accepted waits are owned by their Thread outside its microthread stacks and
are detached by exact stack-disposal hooks. A worker completion retires only
its own wait identity. A dead Thread can still finish an already accepted
active call until native release; the completion check therefore uses the
attached origin and native release/context state, rather than death alone.

The allocation sweep starts after both work queues have been initialized.
It covers prepared admission, completion and wake, not first-use native worker
bootstrap failure. `SINGLE_THREADED=0` exercises the same controls with multiple
workers. These are local host controls, not guest-runtime qualification.

`BENCH="<seconds> [calls]"` also prints the latency of fast calls arriving
every millisecond during a slow call of that many seconds, with the work done
in the call and through `runBlocking()`.

Like `microthread_migration`, it runs without sanitizers, because it switches
real stacks.
