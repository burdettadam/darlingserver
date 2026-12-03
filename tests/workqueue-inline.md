# Inline work queue checks

Host-only test, no darlingserver build needed. From the repository root:

```sh
tests/run-host.sh workqueue_inline                    # single-threaded queue (the default build)
SINGLE_THREADED=0 tests/run-host.sh workqueue_inline  # multi-threaded queue: tryRunInline refuses
```

`workqueue_inline` includes the unchanged `internal-include/darlingserver/workers.hpp` and checks
`WorkQueue::tryRunInline`: an idle queue runs the item on the calling thread, items queued meanwhile
(a woken thread, another producer) run before it returns and never concurrently with it, and a queue
whose worker is busy refuses.

`workqueue_prepared` includes the same production header and checks reusable
prepared slots, queued ownership, allocation-denied posting, coalescing and the
inline drain path. Its single-worker mixed-lane control queues ordinary work
while a prepared callback repeatedly reposts itself. Bounded alternation lets
both lanes progress, with FIFO preserved inside each lane. The historical
strict prepared priority reaches the control's 10,000-callback cap before the
ordinary item runs; the corrected policy runs the ordinary item before that
chain. See [async ownership](kernel-async-ownership.md) for the measured receipt.

`message_recv` additionally pins that `receiveMany` treats a short `recvmmsg` batch as a drained socket
and keeps going after a full one.
