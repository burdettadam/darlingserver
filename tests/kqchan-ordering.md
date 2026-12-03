# Process-event queue ordering control

This native control measures one server queue/transport prerequisite for a
proposed independent managed-exec witness. It does **not** implement or qualify
a public `kevent` fence, observe a guest exec, establish saved-ID publication,
or inspect a running server's private state.

## Executed production pieces

`run-kqchan-ordering.sh` compiles the actual `kqchan.hpp` class declarations and
field defaults. It extracts complete constructors/destructors and the complete
notification, deferred notification, process modification, process read, event
notification and event-check scheduling methods from `src/kqchan.cpp`. The
actual `Message`/`MessageQueue` implementation and native `FD` implementation
are compiled from their source files. The RPC supplement provides the actual
packet layouts. No production source is changed by this increment.

Real nonblocking `AF_UNIX/SOCK_SEQPACKET` sockets carry the packets. The
backpressure case fills the native send queue until the kernel returns
`EAGAIN`, then observes the actual queue retain and retry both packets in order.
It does not inject a synthetic send error.

The fixture deliberately substitutes Process registry/attachment, monitor
dispatch, logging and kernel-microthread scheduling. Unexpected registry or
monitor use throws. Actual `sendMany` invokes each successful-send callback
inline under its queue lock. That callback schedules the subsequent event-check
lambda; the fixture collects those event checks and runs them sequentially
after `sendMany` returns. This does not prove the production scheduler's
concurrency or ordering. A monotonic enqueue count checks that blocked delivery
did not schedule a check, even after the controlled scheduler drains. The real class's existing
Process friendship permits fixture access without changing production
visibility. The only duct-tape type needed by that header is an opaque,
unexercised Mach-port member.

## Cases and meaning

| Control | Required observation |
|---|---|
| Fresh, empty channel | Actual target/event fields and notification defaults are intact; a successful modification acknowledgement reaches the peer and no event is pending. |
| Earlier queued event | Completing event notification before modification puts the notification before its acknowledgement. The strict observer rejects that notification as an acknowledgement; the actual process read returns `NOTE_EXEC`. |
| Native backpressure | An actually full send queue retains the earlier notification and later acknowledgement. No subsequent event check is scheduled before delivery. After draining exactly the filler, a native `EAGAIN` confirms neither packet arrived early. Retry preserves their order. |
| Explicit deferred-read state | An event can already be pending while its notification is deferred. Modification acknowledgement arrives first; releasing deferral delivers the earlier notification afterward. This is a counterexample to using acknowledgement alone, and is outside the fresh-channel precondition. |
| Endpoint failure | Closing the sending endpoint produces EOF, not a successful acknowledgement. An unsent queued reply is not received success. |
| Observation guards | A nonzero reply error, short reply and native packet truncation cannot be accepted as a successful acknowledgement. |

The deferred state is explicitly supplied by the fixture using the same fields
set by the production read path. It is not a measured concurrent read schedule.
The ordinary event-read case does execute the actual complete read method.

The packet observer is a small strict fixture reader; it is **not** the public
libkqueue parser. Empty native reads are recorded observations, not standalone
evidence that no earlier event exists. No retry discards an unexpected
notification to manufacture an event-free result.

## Local validation

On 2 December 2026 (America/Denver), the final fixture passed **33 checks with
GCC/G++ 14.2.0**, **33 with Clang 19.1.7**, and **33 with ASan/UBSan**. LeakSanitizer
was disabled in this executor; no leak-detection qualification is claimed.
The extracted actual CMake registration passed **1/1 in 4.59 seconds**, using
the driver and all 33 checks. Full composed CI is a separate result.

A deliberate negative control changed only `MessageQueue::push` in a scratch
copy from appending to prepending. The unchanged fixture failed **4 of 33
checks**, rejecting reversed notification/acknowledgement order both normally
and after native backpressure. A second scratch-only control invoked the send
callback prematurely during queue insertion. It failed **2 of 33 checks**:
the monotonic enqueue count detected work before delivery, and an unsent
endpoint case left scheduled work behind. These are fixture sensitivity
controls, not historical production defects or before/after fix claims.

The initial Clang build exposed an unused private target field because the
fixture does not compile monitor setup. The final fresh-state predicate also
checks the constructor's requested target and event; strict warnings remain
enabled. The existing signed-comparison accommodation is confined to the
unchanged `message.cpp` translation unit.

Run with:

```sh
sh tests/run-kqchan-ordering.sh
sh tests/run-kqchan-ordering.sh clang++
ASAN_OPTIONS=detect_leaks=0 KQCHAN_ORDERING_SANITIZE=1 sh tests/run-kqchan-ordering.sh
```

An optional second argument selects another production source tree while
keeping this fixture. CMake registers `darlingserver_kqchan_ordering` with a
30-second timeout and `FAIL|BLOCKED` failure expressions. The executable has a
15-second bound.

## Remaining witness requirements

The fresh-channel result supports only the inspected queue segment: when an
event notification finishes before a later modification, its packet cannot be
overtaken in the measured native send path. The full witness must still bind
that event publication to the held target's exact exec/RPC phase, establish a
completed fresh subscription without earlier read/notification activity, and
exercise the real public libkqueue modification/receipt/drain behavior.

The pinned public client can report an invalid reply when a notification is
already queued. Such a result remains failure or inconclusive evidence; it
cannot be retried into absence. Production concurrency, target lifetime,
authenticated observations, cancellation retirement and credential-state
discrimination remain separate obligations. This test supplies no result to
the complete fork/exec transition gate.

## Provenance

The fixture is independently written around this project's class, method and
transport contracts. Native socket behavior is observed directly. No external
implementation, restricted source or binary instruction inspection was used.
