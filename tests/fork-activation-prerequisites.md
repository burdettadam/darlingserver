# Fork activation prerequisites after RPC descriptor repair

Status: documentation-only source audit, December 1, 2026. No implementation,
test execution, registration policy, native credential change or fork activation
is added. **Sudo replacement remains NOT QUALIFIED.** The ordered work below is
a review plan, not approval of an unimplemented protocol or lifetime mechanism.

## Exact source cohort

| Repository | Audited revision |
|---|---|
| `burdettadam/darlingserver` | `27efd2912b7300b735f766d66019c5d5d1beea86` |
| `burdettadam/darling-xnu` | `0ad86bde13f5dad1e2f206be48f75a502f030c3a` |
| `burdettadam/darling` | `cd5ec1b8dd8141c322af3224a5d97c72068d94a4` |

These are the source inputs of [integration run 46786835410][run]; this audit
does not report that run's result. The separately published [activation design
at `5d09c138`][design] remains the full design reference. The earlier
[reservation foundation](fork-reservation.md) is useful but insufficient for
activation. Keep all development, reviews and CI on the public forks, with the
existing `ci-approval` environment and standard public hosted runners. No paid
infrastructure, Actions cache, artifact upload or upstream write is authorized
by this checkpoint. The branch backing upstream PR #2831 remains excluded.

## Already repaired: do not repeat historical findings as current defects

`Call::callFromMessage` in `src/call.cpp` now validates the minimum fixed request
body size before registration reads check-in fields or changes a thread. The
supported legacy `sigprocess` envelope is normalized explicitly. The older
design's statement that check-in fields precede this size check is historical.
This repair does not establish all descriptor or registration authorization.

`MessageQueue::receiveMany` in `src/message.cpp` already receives with
`MSG_CMSG_CLOEXEC | MSG_DONTWAIT` and rejects body/control truncation while
retaining descriptor cleanup. The remaining atomic-CLOEXEC prerequisite is on
the client paths receiving future private descriptors, including nested calls.

The selected [RPC reply ownership component](rpc-reply-descriptor-ownership.md)
validates received descriptors before output or borrowed forwarding and closes
unclaimed originals. It does not repair XNU's push acknowledgement wait, S2C
dispatch validation, private receipt policy or fork authority lifecycle.

## Current state and missing boundaries

| Boundary | Current source behavior | Still required |
|---|---|---|
| Capture/native fork | `tryCaptureForkCredentials` unlocks before returning. `credentials` and `setGroups` have no fork barrier. | Prevent successful mutation between capture and the actual native memory snapshot. |
| Child installation | `Process::Process` copies a live selected parent's state. It does not consume `ForkCredentials`. | Install captured state before child publication. |
| Unknown registration | Any unknown managed caller can reach `registerIfAbsent(header->pid, ...)`. Fork check-in supplies a parent namespace PID. | Authenticated child admission and closure of the old unknown-caller bypass. |
| Retained sender identity | `Call` retains the client header and reply address, not the actual SCM identity. | Carry authenticated transport identity into unregistered-child processing. |
| Native lifetime | The constructor accepts a supplied lifetime descriptor or performs a later numeric `pidfd_open`. | Pin and validate the sending process across queueing, death and PID reuse. |
| Registry publication | `registerIfAbsent` invokes its factory under the native registry lock. | Claim IDs briefly, construct outside native locks, publish only complete state. |
| Parent completion | All forks share `_dtapeForkWaitSemaphore`. | Match each completion to one preparation and child. |
| Other inherited state | Constructor/check-in read parent metadata and task state at separate times. | Capture/install the required mutable Process/Mach state coherently. |

The relevant code is in `src/process-fork.cpp`, `src/process.cpp`, `src/call.cpp`,
`internal-include/darlingserver/{call,registry}.hpp` and `duct-tape/src/task.c`.
Reading an immutable old credential tuple does not make a later native fork
consistent: another thread can complete a mutation and publish a memory marker
before native fork, leaving the child with the new memory and old credentials.
That is reasoning from the current two-stage path, not a macOS observation.

## Preserve and reuse the reservation primitive

`ForkReservation` uses a real pipe writer as deliberately delegable authority,
with one terminal consumption and last-writer abandonment. Its existing tests
cover duplicated, inherited and queued SCM_RIGHTS references. FD possession
does not prove native parentage; a preexisting recipient can receive delegation.

`consume` requires its caller to derive PID from kernel message credentials and
make the registration decision with collision exclusion. It supplies neither
policy itself. Successful consumption moves the snapshot out permanently;
construction failure must not rearm it. Completion state therefore needs its
own lifetime. Retaining a parent task/Process preserves references, not every
mutable field later read by a constructor. No preparation/check-in RPC should
expose this foundation while these activation gates remain open.

## Ordered, separable follow-on components

### 1. Borrowed reply lifetime and private reception

First repair and test the actual XNU push acknowledgement wait. Its request
names the caller's reply-buffer address; the server copies that memory before
acknowledging it. The current client ignores the acknowledgement read result,
so an interrupted read can return while the server still needs that buffer.
This is independent of private fork authority and should remain a small change.

Separately prove S2C message/descriptor ownership and opt-in atomic CLOEXEC for
private replies. A future prepare wrapper is insufficient if a nested interrupt
wrapper can receive its reply first. Preserve ordinary user-visible descriptor
flags. Exercise the actual hook paths; the current host forwarding model does
not execute the XNU acknowledgement wait.

### 2. Per-fork operation state and parent completion

Reuse `ForkReservation` in an inactive per-fork operation object with independent
completion state. A separate parent completion-reader and server writer can
identify one child without the shared Process semaphore. This remains a
proposal requiring review of the state machine and closure order.

Distinguish captured authority, native boundary outstanding/completed/failed,
terminal consumption, child publication/failure, abandonment and issuer death.
The mutation boundary and parent completion are different events. Release the
former after native fork, before waiting for registration. Complete the latter
only for this operation. Parent loss must produce cleanup rather than SIGPIPE
termination; status writes must be bounded and nonblocking. Release snapshots
and final task references outside native locks. Keep terminal consumption
terminal even if child construction subsequently fails.

After native fork creates a child, an initialization failure must not be reported
as a no-child-created fork failure. Review the parent return and child fatal
termination paths against the public fork contract and normal wait/reaping.
Preparation/native-fork failure and post-creation failure are distinct cases.

### 3. Mutation admission through the native fork boundary

Cover actual ID mutations, `setGroups`, exec/task replacement and death under
one admission design. Keep GET/token/taint reads and unrelated RPCs usable.
Do not hold a native mutex across RPC, native fork or microthread suspension,
and do not expose internal contention as an invented public setter error.

The existing `dtape_condvar`/`dtape_mutex` and their unsignaled-wakeup tests are
candidates to evaluate, not selected or approved mechanisms. Prove the lock
order, multi-waiter behavior, interruption, lost-wakeup prevention, death and
lost-acknowledgement recovery. Likewise, neither a boundary RPC nor authority
pipe control words have been selected. Any acknowledgement must identify the
issuer and matching operation without treating a supplied PID as authority.

The defining regression forces capture -> successful mutation -> shared-memory
marker -> native fork. With exclusion, mutation cannot report success before
the native boundary; after release it finishes even while child check-in is
delayed. Exercise IDs, groups and sticky taint and retain the failing control.

### 4. Authenticated lifetime and transactional registration

Retain actual transport identity, validate namespace identity and authority
descriptors, and pin sender lifetime before consumption. An arbitrary lifetime
pipe is not identity proof. A late numeric pidfd lookup alone does not settle
death/PID-reuse races. Kernel-attached pidfds and validated transferred
self-pidfds are unevaluated alternatives; neither is selected or approved here.
Supported-kernel requirements, namespace mapping and rejection behavior still
need explicit public-contract review and tests.

Claim native and namespace IDs under a short registry lock; construct/install
in kernel context outside it; publish a complete Process/Thread or remove the
claim and fail terminally. Every registration route must honor pending claims.
The old unknown-managed-call route cannot remain a bypass after activation.

`src/darlingserver.cpp` already owns `launchdGlobalPID` and its startup socketpair,
but `Server(prefix)` receives neither. They are possible bootstrap anchors,
not an approved policy. Audit native ELF/Mach re-entry and launcher behavior
before restricting unknown registration. Preserve known-process thread/exec
check-ins through their appropriate existing path.

### 5. Complete captured installation and client activation

Inventory the mutable vchroot, signing state/image, architecture, executable
path/UUID, dyld metadata and inherited Mach port state read by construction and
check-in. Reuse existing ownership helpers. A credential-only barrier must not
be described as a complete Process/Mach snapshot. Install captured credentials,
groups and taint before publication; preserve inherited audit/session fields
and derive child PID fields from validated registration. Do not apply exec
saved-ID normalization to fork.

Only then wire the normal client. Preserve the host-libc `native_fork` route,
psynch/loader lock ordering and existing child reset order. Check guard insertion
failures, preserve only the child's own authority, close unrelated inherited
authorities/completion FDs, and keep guest handlers out until registration and
cleanup finish. The outer signal mask must preserve original real-time bits
and usable internal RPC/S2C behavior. `vfork` and `posix_spawn` already reuse
`sys_fork`; keep a single inheritance path.

## Reusable tests and the legacy migration gate

| Existing fixture | Coverage to retain and extend |
|---|---|
| `fork_reservation_test.cpp` | Real pipes, one-use/delegated authority, competing consumers, queued references, death and unrelated inherited authorities. |
| `fork_snapshot_test.cpp` | Actual capture/copy, mutation at unlock, coherent taint, replacement, parent removal and deferred task release. |
| `process_credentials_test.cpp` | Actual ID/group methods and RPCs; forced task selection and no native lock across waits/notification/final release. |
| `call_body_validation_test.cpp` | Actual extracted dispatch; malformed bodies refused before registration, descriptor extraction or thread changes. |
| `call_peer_uid`, `call_pid_order`, `call_thread_owner` | Existing transport identity and registration ordering. |
| `process_fork_architecture`, `launchd_handshake` | Inherited architecture and startup sequencing. |
| Generated RPC descriptor fixture | Actual received/forwarded rights ownership and retained failure controls. |

`call_fork_checkin_test.cpp` currently expects a client-named fork parent and
automatic registration from another first managed call. These are passing tests
of the legacy mechanism. A registration rewrite must explicitly review their
migration, preserve useful known-process/architecture coverage and add the new
unauthorized-registration failures. Never silently invert or delete them.

Required new coverage includes reverse-order concurrent completion; guard
exhaustion; parent/child death at each boundary; discarded replies; collision,
replay and failed publication; actual captured-state installation; public
fork/vfork/posix_spawn; and unchanged native IDs/groups. Host success does not
replace matching guest CTests. No tests in this audit were implemented or run.

## Provenance and scope

This audit uses existing Darling source, the immutable design checkpoint and
public Linux [pidfd_open](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)
and [Unix socket](https://man7.org/linux/man-pages/man7/unix.7.html) documentation.
The existing XNU public `bsd/man/man2/fork.2` manual is the return-contract
reference named by the design. No external implementation, restricted Apple
source, saved-ID observation or new public API behavior was adopted. The
storage-design review is outside this audit; its existing authentication block
was not bypassed. Trusted set-ID/clean exec, persistent ownership/access and
real PAM remain separate replacement gates.

[run]: https://github.com/burdettadam/darling/actions/runs/46786835410
[design]: https://github.com/burdettadam/darlingserver/blob/5d09c138fb3cea84988f7ffeeaa805a91142d354/tests/fork-activation-design.md
