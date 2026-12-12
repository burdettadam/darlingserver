# Process-owned managed exec attempts

The current continuation connects the existing attempt identities to an exact
managed-loader check-in and a separate ordinary completion. See
[exec-protocol.md](exec-protocol.md) for the current protocol, source-bound
controls, matched-version behavior and remaining qualification boundaries.
`darlingserver_exec_attempts` now covers both the historical accounting defect
and that connected protocol.

## Retained replacement-capture submission

`beginExecReplacement` retains its capture inputs and prepared kernel cleanup
when submission is refused. Its existing status checks run with both locks
held, with the same identity/death order, before any accepted cancellation
sample. A refused operation omits cancellation: an invalid selection returns
its existing error, while a current selection preserves the compatibility
exception. The native image has already changed at this boundary; retention
grants no retry or predecessor-image authority.

The focused controls extract the exact `CaptureOwners` through post-capture
matching block from `src/process.cpp`. The wrapper supplies already-selected
inputs, leaving the whole-method selected-startup gate closed. The existing
fixture uses the actual `BlockingSubmission`, control, token, domain,
`PreparedKernelWork`, and readable-object descriptor code. Execution is
synchronous; a detached cleanup slot models deferred kernel cleanup without
claiming native scheduling. Task retain/release, the capture transport and
native memory output remain models.

Controls cover sealed current and invalid selections, dead-plus-stale
precedence, no cancellation observation after identity failure, all three
accepted fallback reasons, sampling under the locks, retained inputs through
the refused recheck, cleanup posting and release after unlock, completion-only
owner recovery, native-error precedence, and narrow exception translation
before the submission outcome and inside the callback. A modeled successful
capture with no memory owner remains unsuccessful at the real matching check.
The printed `UNREACHED` line records the unqualified native/authority paths.

Run just this component with `EXEC_REPLACEMENT_CAPTURE_ONLY=1 sh
tests/run-exec-attempts.sh`. For unchanged controls against an immutable older
block, set `EXEC_REPLACEMENT_CAPTURE_SOURCE` to that revision's `process.cpp`.
That option changes only the extracted capture block; this is an explicit
old-block/new-controls composition, not a full historical build. The normal
runner executes both the existing lifecycle controls and this component.

The following sections preserve the scope and results of the earlier,
server-only accounting correction. Its final combined server revision was
`9d3d3f866eef9b84ac7983d59a15b4f8c25f1ce1`; the following vchroot revision
`4c6c93b349caae7735fd8b05c3daeb99193137f8` retains that accounting behavior and
is the baseline for the new protocol controls. Statements below about unchanged
RPC fields and the missing winning-attempt handoff describe that historical
increment, not the connected protocol now under development.

This is a bounded lifecycle correction. It prevents an old checkout's delayed
failure from cancelling a newer image's checkout. It does not implement a
credential candidate, select new saved-ID rules, identify the executable from
its pathname, or qualify the complete managed-exec transaction boundary.

## Demonstrated ordering defect

Previously `Process` counted pending managed checkouts. Any returning failure
decremented that count, even when its pipe callback belonged to an image that
had already been replaced:

| Order | Actual lifecycle event | Previous accounting |
|---|---|---|
| 1 | Managed attempt A returns failure; its failure-byte callback is delayed. | A remains counted. |
| 2 | Attempt B succeeds and the new main thread checks in. | Replacement resets the count to zero. |
| 3 | The new image starts managed attempt C. | The count becomes one. |
| 4 | A's delayed pipe callback executes. | It decrements C's count to zero. |
| 5 | C succeeds and its new image checks in. | The check-in misses required task replacement. |

The native control runs the actual `Checkout::processCall` callback and full
`Process::notifyCheckin` bodies with real pipe EOF/failure-byte events. It
controls dispatch order directly; no sleep or scheduling assumption establishes
this sequence.

## Authority, locking and failure behavior

`Process` now assigns a unique 64-bit identity to each managed checkout. The
pending set and last assigned identity share the existing Process `_rwlock`.
IDs are local to one Process and are never reused during that Process's lifetime,
including across image replacements. The callback retains its existing weak
Process reference and captures exactly its checkout ID. Failure removes only
that ID; an unknown, duplicated or retired ID has no effect on another attempt.

The existing non-fork main-thread check-in remains the replacement trigger.
Before its first unlock for thread/task cleanup it retires the entire old-image
cohort. No trailing reset can erase a checkout registered while cleanup has
temporarily released the lock. Process death also retires pending attempts.
Initial registration, worker registration, fork-parent notification and the
existing non-managed-exec death path retain their roles. A new child Process
does not inherit pending attempts or its parent's counter.

`noteExecCheckout` returns `-ESRCH` for a dead Process, `-ENOMEM` for pending-set
allocation failure, and `-EOVERFLOW` when the identity space is exhausted.
Every such failure leaves the output ID and existing pending state unchanged.
The sequence saturates; it never wraps into a retired callback's identity.
Checkout records state before replying to the client. If monitor construction
or registration throws, the call removes only the newly recorded attempt and
rethrows the existing setup exception.

This changes internal Process/Call bookkeeping only. Existing RPC numbers,
wire fields, client permissions, loader calls, task credential transitions and
path handling are unchanged. Native task/thread destruction and notifications
retain their existing lock ordering; the new bookkeeping holds only `_rwlock`
and never waits on a pipe or monitor callback while holding it.

## Actual-source native controls

From the component directory:

```sh
sh tests/run-exec-attempts.sh
ASAN_OPTIONS=detect_leaks=0 EXEC_ATTEMPTS_SANITIZE=1 sh tests/run-exec-attempts.sh
```

The first optional argument selects the native C++ compiler; the second selects
an alternative source tree. CTest registers `darlingserver_exec_attempts`, passing
the configured native compiler, with a 30-second outer timeout. The child has
a 15-second alarm. No Darling guest, root privilege or global kernel-policy
change is required.

The driver extracts the actual `notifyCheckin`, `noteExecCheckout`,
`_noteSelectedExecCheckout`,
`noteExecFailed`, `notifyDead` and `Checkout::processCall` implementations from
the chosen source. The fixture supplies task/thread/registry interfaces and
records task generations and normal exec/death/fork notifications. It uses
real pthread-backed C++ locks, descriptors, pipe reads and EOF. Controlled
monitor dispatch exercises the real captured callback, including the A/B/C
ordering. Separate controls cover cancellation within a cohort, duplicate and
unknown IDs, new checkouts during both unlocked worker retirement and old-task
release, initial/worker/fork classification, death, allocation failure and
identity exhaustion.

Monitor construction and registration fault injection validates pending-token
rollback in the actual Checkout body. The registry adapter is deliberately
small; this control does not establish real `Server::addMonitor` epoll or lock
exception safety. Task adapters likewise do not substitute for actual guest
task creation, credential observation or fork/exec qualification.

### Image activity across checkout generations

`Process::_blockingImageLifetime` is the parent for explicitly enrolled work
selected against one native image. `_blockingImageDomain` is the current
admission child. Selected and legacy checkout publish a new sibling under the
same parent, then cancel the previous child. Failed or acknowledged canceled
checkouts do not reset the parent. Retained selections can still enroll after
that cancellation, and both old and new callbacks remain counted until their
actual return or exception. A current child reporting zero is not evidence
that the image parent is idle.

Selected checkout captures the image parent with preparation and revalidates
both under its final locks before credential planning. Its child and map node
are prepared outside those locks. The legacy path prepares its child under
the same Process lock used for the existing pending-map insertion; this
prevents a changed native image from receiving a child of an older parent.
It preserves allocation-before-final-validation ordering and adds no wait,
retry loop or error class.

Actual replacement prepares a fresh parent and child before mutation and
publishes them with the native image sequence. The outgoing parent receives
`ImageRetired`, covering every historical admission child. Both local retired
owners are released before capture or native replacement work can suspend.
Process death invalidates the Process first, requests `ProcessDied` on its
current image parent, and releases local domain owners outside the lock.
Previously replaced images retain their own image-retirement state.

Image operations, initial capture and executable preparation use this image
lineage. Executable preparation finishes its callback before publishing the
prepared source used by checkout. Replacement capture and Bind/Admit/Confirm
remain under independent exact-attempt domains, with Bind a child. Neither
shared native Thread identity nor retained captures merge these scopes.
Legacy/null-domain work, kernel execution/cleanup lanes, native/Mach work
outside typed offload, completion/wake publication and capture destruction
remain excluded. There is no production seal caller or image-wide native
quiescence claim.

The added controls hold actual host callbacks while executing both checkout
bodies, failed/canceled generations, replacement and death. They verify old
selection retention, sibling cancellation isolation, independent attempt/Bind
counts, allocation/credential refusal, intervening replacement during child
preparation, and the legacy publication lock. The callback adapter uses the
production control/domain API synchronously; it does not simulate a native
guest scheduler. Selected metadata, its admission gate and credential planning
are explicit test seams. Real source descriptors are pinned and matched, but
these controls do not authenticate guest image authority. The weak-owner
control observes release before legacy native creation; unconditional release
before selected capture is also a source-review/build obligation.

The historical source can be reproduced without changing the checkout:

```sh
baseline=$(mktemp -d)
mkdir -p "$baseline/src"
for source in process.cpp call.cpp; do
    git show "fdcbd48853a260be5430dffa69ef49f07d647c17:src/$source" > "$baseline/src/$source"
done
sh tests/run-exec-attempts.sh c++ "$baseline"
```

For that source the fixture adapts only the old no-token method signatures;
the extracted production bodies are unchanged. Allocation and identity-exhaustion
controls for the new return-value interface run only against the corrected source.
The baseline command must fail; a host-control pass never fills a guest gate.

Observed on x86_64 Linux with Debian GCC 14.2.0-19: the historical bodies run
24 shared checks with 16 failing assertions, including the direct A/B/C missed
replacement and its follow-on state checks. These are failed assertions, not
16 independently diagnosed defects. The corrected bodies pass all 27 checks.
AddressSanitizer/UndefinedBehaviorSanitizer also pass all 27 checks. Leak
detection was disabled only for that recorded sanitizer invocation because the
development executor does not support it. The existing Process-info control
continues to pass its 39 checks; the full source build and guest execution of
this increment remain separate requirements.
These counts were recorded with the earlier accounting fixture. The current
expanded driver adds protocol assertions, so running it against either
historical source produces additional expected failures; current counts and
the exact protocol baseline are recorded in `exec-protocol.md`.

## Historical transaction boundary

That increment's check-in RPC carries no checkout identity. Therefore its
bookkeeping retires an old-image cohort but cannot identify which member won
when concurrent native exec attempts were pending. Pipe EOF cannot resolve
that ambiguity: a successful exec closes every close-on-exec writer in the
process, including writers belonging to other pending attempts.

Exact winning-attempt matching required a separate reviewed production
checkout/check-in and loader handoff. That handoff must preserve caller/Process
identity and carry the particular managed attempt across image replacement;
an environment string by itself is neither executable provenance nor a
credential authorization decision. Candidate credential preparation,
independent public-state observations and the successful/failed managed-exec
ordering witness remain outstanding. This component does not claim full
managed-exec transaction or saved-ID qualification.

## Provenance

The correction and independently written controls use the project's existing
Process, Call and lifecycle code under GPL-3.0-or-later. The defect and ordering
are established from that source and the source-bound native control. No Apple
implementation, binary instruction inspection or application-specific bypass
is involved.
