# Constructor-bound fork check-in

The existing production `Process::notifyCheckin` transition now belongs to a
Process constructed as a fork child, and only its main thread can complete it.
The transition is consumed once under the Process lock. A repeated main-thread
request receives success without another semaphore signal or `NOTE_FORK`.
Worker announcements and an ordinary Process's fork announcement return
`EPROTO`; ordinary worker registration does not consume the transition.

Previously every `is_fork` check-in could notify the selected parent. A repeated
or worker request could therefore leave an extra signal in the process-wide
fork-wait semaphore, allowing a later wait to finish before its child arrived.
The correction lives in the real Process transition and uses the existing
Checkin handler's main-thread classification. It changes no wire fields or
private protocol version.

The constructor also copies executable path and UUID while it already holds
the selected parent's state lock, together with the retained task selection,
architecture and other Process fields. Check-in no longer rereads those two
fields from a parent that might have executed another image after that selection.
Managed image replacement retires the old fork-check-in classification. Pending
or active replacement and Process death retain their existing rejection priority.

Parent notification runs after the child's native lock is released. The change
adds no native lock around RPC, a fork wait or native creation. A child whose named
parent has disappeared, was marked dead or lost its task receives ESRCH before
registration publishes a task. The request rolls back without waking the
adopter. The paired client exits directly on ESRCH without another guest call.
A parent lost after successful
inheritance still requires no wake-up if its Process has disappeared.

This refusal prevents adopting the reaper's state in this case. It cannot
authenticate a live parent claim or restore the original task after exit.
Preserving orphan execution requires a verified snapshot from native creation.
Unnamed legacy requests and reused namespace IDs remain separate review items.

## Source-bound checks

From the component directory:

```sh
sh tests/run-exec-attempts.sh c++
SANITIZE=undefined sh tests/run-host.sh process_fork_architecture
ASAN_OPTIONS=detect_leaks=0 EXEC_ATTEMPTS_SANITIZE=1 sh tests/run-exec-attempts.sh c++
```

The existing exec driver extracts the full real Process and Checkin-handler
bodies. Its added controls cover worker rejection, ordinary worker registration,
first arrival, repeated arrival, simultaneous native-thread arrivals, ordinary
Process rejection, orphan suppression, unavailable parent, pending exec, image
replacement and death. Real native locks protect the tested state; task and
notification adapters record the resulting effects. The constructor driver
extracts the complete real constructor and changes the parent's task and image
description after its initial state selection, before task construction resumes.

These tests exercise the connected production transitions. Their native task,
registry and semaphore adapters do not execute a Darling guest.

On x86_64 Linux with GCC 14.2.0, the updated exec driver passed all **146**
checks, including **13** added lifecycle checks, both normally and with
AddressSanitizer/UndefinedBehaviorSanitizer. Leak detection was disabled for the
recorded sanitizer invocation. The constructor driver passed all **20** checks
with UndefinedBehaviorSanitizer. Against the unchanged Process sources at
`e33db46bc39b24a2bba6ff68b34412c5b8a2e9ed`, the same fixtures exited with status 1:
the exec driver had 12 failed assertions and the constructor driver had 2.
These are assertion counts, including consequences of earlier failures, not
14 independently diagnosed defects. No integration build or guest CI run was
used for these measurements.

## Limits

Constructor classification is still part of the existing legacy registration
path. It is **not authenticated native birth evidence**. The existing caller
`parent_pid` override is unchanged; neither that value nor the copied image
description authorizes new credential inheritance or trusted exec metadata.

The constructor snapshot occurs during registration, not at the native fork
boundary. It does not freeze every task or Process field across native creation.
A child now records the generation of the parent semaphore with the retained
task. Replacement advances that generation at semaphore publication. A delayed
check-in still reports the fork event once, but cannot signal the new image.
An abandoned checkout leaves the original waiter intact.

The process-wide waiter still cannot distinguish concurrent forks
whose different children arrive out of order. No reservation is activated by
this change. Those remaining requirements are recorded in
[fork-reservation.md](fork-reservation.md), including complete inherited-state
capture, authenticated child binding and operation-specific completion.

This transition also requires the child to first register through its fork
check-in. An earlier RPC that constructs an ordinary Process leaves no pending
fork transition, so a later `is_fork` announcement now returns `EPROTO`. That
earlier registration already omitted constructor-specific fork inheritance;
accepting a later announcement would not repair it. Native libc child callbacks
run before the XNU wrapper's explicit check-in, and the wrapper restores its
native signal mask before that check-in. The host controls do not establish
that every guest callback or signal ordering preserves first registration.

Consumption precedes the existing parent-notification operations. It provides
at-most-once notification attempts, not transactional delivery across arbitrary
exceptions. In particular, the existing listening-kqchannel collection copy may
throw after the semaphore signal; a repeated arrival does not replay that
notification. The controls do not inject allocation failure in this notification
path or qualify guest notification delivery under resource exhaustion.

This is independently written maintenance of Darling's existing internal
lifecycle. It introduces no new Darwin saved-ID rule, public API quirk or
restricted-source dependency.
