# Protected startup enrollment

The optional DARLING_COMPOSEFS_EXEC_SUPERVISOR build setting requires a fixed
DARLING_COMPOSEFS_INSTALLATION_ROOT. It defaults to OFF. When enabled, failure
to enroll retires the waiting child. The current installation formats continue
to disallow guest credential activation.

For protected Legacy startup, DARLING_LEGACY_SUPERVISOR_ENROLLMENT also
defaults to OFF. It requires the pinned generation root, identifier and
manifest. After lower verification and the permanent native ID drop, the
launcher enrolls the waiting child through the same protected endpoint.
The server retains the channel pair and checks the manifest and resources
again before release. On native Legacy check-in, the direct child's
registration pidfd must match the retained startup pin and both reply
channels must still be live. Descendants do not inherit the enrollment.
This check supplies neither a managed filesystem nor an image or credential grant.

After dropping native privileges, the server connects to the pinned native
/run/darling/exec-supervisor.sock inode. Its parent directories must be
root-owned and writable only by root. The root-owned socket must allow the
dropped launcher to connect without granting world write access. The listening
process and both returned channels must identify the same live supervisor
with native UID and GID zero. An independent socket activator with a different
PID does not meet this requirement.

## Ordinary startup contract for review

The proposed host action covers one ordinary start of the selected
installation for the invoking user. It grants no guest command, account
transition, prefix ownership change or permission to run sudo. Keep the
guest command and its arguments on the existing shellspawn path. The
ComposeFS selection must still have `guest_activation` set to false.

The installed service currently has neither a start action nor a worker
for registered sessions. Its enrollment socket
is dedicated to the server protocol below. Never treat a connection there
as a start request. The [polkit controls](polkit/README.md) exercise only
refusal. They deliberately fail on an affirmative response.

| Boundary | Evidence required before proceeding | Failure handling |
| --- | --- | --- |
| Original request | Independently established real invoking IDs, original live process and connection, and the selected installation and owner | Reject missing or inconsistent evidence before preparing a prefix |
| Host decision | A fresh polkit decision for that request alone, with no retained authorization | Refuse denial, unresolved challenge, unavailable authority, timeout or disconnect |
| Process creation | The supervisor owns the direct child and retains its kernel lifetime handle. Observer exclusion applies from creation | Retire the attempt on any missing evidence. Never adopt an externally created caller |
| Enrollment | The same installation, expected executables and live process chain match the single launch record | Consume the attempt on failure. Require fresh evidence on retry |

The request and the child are distinct processes. A socket peer identifies
the connector. Its credentials cannot by themselves establish the real
invoking IDs of a set-ID client. A systemd unit's account, logind membership
or the installation's launcher IDs cannot substitute for the original
request. A polkit result does not change the service child's real IDs.
The installed unit must retain its sandbox and ownership restrictions.

Acceptance requires the installed CLI to start a stopped prefix through
the service, reach launchd and shellspawn, and return zero from
`darling shell /usr/bin/true`. Check real and effective IDs separately with
`darling shell /usr/bin/id` against the expected ordinary account. Verify
installed supplementary groups independently of directory membership.
Reject unsolicited or repeated enrollment without publishing a new PID
or readiness. Release all resources for the refused attempt and verify
clean shutdown and fresh startup. A test wrapper, a previously running prefix or an isolated
policy response cannot establish this result. Restricted execution and
unchanged sudo authentication require separate guest qualification.

### Ordinary request evidence

For an initial-image launch, retain one ordinary requester per dedicated
connection. Enable SO_PASSCRED before listening. Keep the same retained
request across nonblocking reads so the original deadline and single-use
state survive. The connector must send one byte (\`S\`) with no descriptors.
The receiver compares the kernel sender with the pinned connector and
checks its ordinary IDs before and after receipt. Discard the connection
after a terminal error or a completed attempt. Never retain it again for
another start. The private policy fixture uses a different marker (\`R\`).

This check establishes who sent the request. It cannot grant host approval
or replace the independent installation and lifecycle checks. The installed
service exposes no ordinary start endpoint yet.

## Local SOCK_SEQPACKET protocol

1. The launcher sends one native-endian 40-byte Enrollment packet containing
   format 4 (uint32), native child PID (int32) and the selected manifest
   digest (32 raw bytes). One SCM_RIGHTS descriptor pins the waiting child.
2. The external service must authenticate the launcher and independently
   authorize the exact child and installed generation against its own launch
   record before replying. The request alone grants no authority. Reject
   unknown, stale or reused records by closing the connection.
3. The service echoes the packet with two fresh SCM_RIGHTS endpoints in
   initial and replacement order. It retains their peers for subsequent
   capture and standard descriptor requests. The launcher verifies sender
   credentials, endpoint identity and child lifetime before publishing either.
   Ordinary enrollments close the control connection here.
4. For a service-created caller with verified birth reports, the server
   keeps the connection until it sends the child gate byte. It then sends
   a single `R` byte without descriptors on that connection. The supervisor
   checks the sender, process lifetimes and capture channels within the
   original enrollment deadline. Missing or invalid confirmation fails
   enrollment. This confirms gate transmission only. Guest execution and
   authentication require separate evidence.

The [standalone enrollment tests](exec/README.md) exercise the exchange
with an unprivileged peer. They do not install a service or qualify native observer exclusion.
A clean tracer and thread check cannot rule out previously granted access.
Integrated acceptance still requires the production supervisor, the required
nonforcing memory policy, protected guest startup, and real sudo and PAM checks.

## Service integration

The `dserver_external_supervisor` library implements enrollment, ordinary paired
memory responses and replies for the three standard descriptors. Construct one `ExternalSupervisor` per
independent launch record, with previously recorded launcher credentials,
child PID, manifest, retained pidfds for both processes and an owned file
descriptor for the installed darlingserver executable. The service pins
the executable from its trusted installation before launch. Never obtain
the expected image from the request or the running tasks.

Enrollment compares both live executable identities with the installation
pin before reading the request and before each reply attempt. These checks
can reject mismatches but cannot prove continuous identity or authorize a
launch. The dual server comparison ends when the child enters its loader.

The service calls `SupervisorEndpoint::listenNative` as native root with
the independently configured launcher group. It checks the ancestry of
`/run/darling` through the same pinned path walk as the launcher, then
delegates to `listenAt`. The helper binds a fresh nonblocking socket, rejects inherited access ACLs
and enables SO_PASSCRED before listening. Directory lifecycle stays with
the owner. A failed setup after bind or a stopped service can leave a node.
Only remove a known retired node while holding exclusive directory ownership.
Never unlink a collision to retry a bind.

For a dedicated listener, `waitPending` waits for readiness under the
caller's absolute deadline, cancellation context and retained caller pidfd.
It leaves the connection queued. Readiness does not identify a peer or
supply a launch record.

For comparison with an independent launch record, `SupervisorDescendants::observe`
takes a caller pidfd and PID plus pinned CLI and server executables. It
samples the single-threaded CLI, server and waiting child before enrollment.
It retains both descendant pidfds on success. Missing procfs children data,
multiple children or identity mismatches fail the observation. These samples
cannot establish continuous ancestry or supply an authorized launch record.

For a separately verified installation such as Composefs, use
`ExternalSupervisor::prepareLaunch` with the manifest digest checked by the
service before launch. Supply the independently recorded caller, launcher,
child, and executable pins, including the loader for initial capture.
The service must verify the configured installation and launcher identity.
The factory checks the launch record and binds enrollment to the supplied
digest. Never use a digest from the enrollment packet or enable Legacy
selection to construct this session.

For a protected legacy installation, link the full build's
`dserver_external_supervisor` and use `ProtectedLegacy::prepareSupervisor`
from `legacy-supervisor.hpp`. The service supplies independently recorded
caller, launcher and child identities and the expected executables. The
helper compares the waiting descendants with those records and takes the
manifest from the configured installation. Disabled enrollment returns
`EOPNOTSUPP`. The session duplicates the caller pidfd and CLI image with
close-on-exec. Enrollment waits monitor caller exit and each reply attempt
rechecks the caller image and parentage. These observations end when
enrollment returns. The CLI may exit while the container continues to run.
No guest privilege is enabled.

Use `acceptEnrollment` on a dedicated listener, or `enroll` with
an already accepted connection. Both paths share one deadline capped at
15 seconds. Cancellation, timeout and refusal consume the record. Serialize
all calls for a session.

After launch, use `runtimeStatus()` to monitor the replacement channel and
the pinned server and child. For writable sessions the supervisor retains
the original writer pidfd until retirement. Status checks and capture waits
report writer exit as `ESRCH`. The server remains responsible for reaping
the writer. A running launchd can start workers. This
snapshot checks visible tracers across both task sets and can return
ESTALE during thread changes. It provides no transaction evidence.
Enrollment, `status()` and standard descriptor exchanges still require a
single-threaded child and can return EBUSY while launchd is running.

## Capture lifetime

Ordinary paired responses require an independently supplied `MemoryLaunch`
before enrollment. It retains the selected native IDs, groups, user namespace
and a verified initial-image snapshot alias. Its fixed descriptor validator
checks shape, not source authorization. The launch owner must deliver an alias
of that same snapshot to the original loader. Legacy sessions omit this record.

After launcher enrollment and startup validation finish, the sole worker calls
`prepareMemoryObserver` while its independent pre-exec gate remains closed.
Memory responses require that exact observer and held generation and leave it
held. `respondStandardsWithObserver` drives separate hold/sample/send/resume
cycles for Admit and Confirm so the child can progress between phases. Terminal
failure begins controlled retirement; the worker must still drain or exit.
The parent native-memory-session fixture checks this protocol with an ordinary
native target. Full Darling native-worker integration and independent production
source authority remain qualification requirements. Privilege activation stays off.

The nonforcing policy check reads one complete, bounded record from procfs.
It requires a single literal `proc_mem.force_override=never` before `--`.
Ambiguous quoting, escapes, single quotes, non-ASCII bytes, conflicting
spellings and truncated records fail closed.

The launcher retains the connected peer pidfd alongside each authenticated
memory descriptor. Both initial and replacement capture use one transaction
implementation. Cancellation before the first send leaves the channel usable.
After an uncertain exchange the channel is retired. An exact cached receipt
can survive socket closure while the child and original peer are still alive.
Credential validation rechecks the memory receipt even when the profile does
not request descriptor metadata.

For initial image requests, pin the expected loader from the trusted
installation before launch and pass the owned `O_PATH | O_CLOEXEC` descriptor
as `initialLoader`. Both tasks still run the server at enrollment. At first
check-in the child must instead match the pinned loader by device and inode.
A matching checksum alone is insufficient. On Legacy startup, the loader
checks in with the source for `vchroot` open, before signing and mapping it.
Only later does `vchroot` exec the configured init program. A check for
mapped `launchd` at this point would reject ordinary startup. Neither an
open source file nor the loader match authorizes a response.

A dedicated worker can call `awaitInitialRequest` immediately after enrollment.
It waits for the initial packet while the launcher starts its workers. One
15-second budget covers readiness and receipt. The wait observes both
process lifetimes and shutdown of either channel. It leaves replacement
data untouched. Cancellation after receipt still retires both channels
without publishing the binding.

If an event loop already signaled initial channel readiness, call
`receiveInitialRequest` directly instead. Both routes consume
one credential-checked request without accepting any descriptors. Both check
the pinned launcher and child across the receive and bind subsequent
standard descriptor requests to the same process identity. Errors retire
the enrolled session. The binding correlates requests only. The service
must independently authorize the image and any reply. Destroy the session
immediately if the responder is unavailable.

## Descriptor requests

On a readable replacement channel, the service calls
`respondStandards(admit, mode, context)` on a dedicated worker. The trusted
launch record supplies the Admit binding and selects the mode. A new Admit
must advance the image sequence without changing the process identity.

- `StandardMode::ObserveOnly` returns one metadata response and releases
  all aliases. Use it when the profile has no confirmation step.
- `StandardMode::PreserveExisting` keeps the original descriptions and
  launcher thread identities through Confirm. Both messages share a single
  deadline of at most 15 seconds. A separate open of the same device fails
  even when every metadata field and redirection matches.
- `StandardMode::RepairClosed` uses the same paired exchange. The service
  must supply a nonblocking, single-use `IssuedStandards` lookup keyed by
  the original Admit binding. At Confirm, all three installed descriptions
  must match the retained issue record, have the recorded status flags,
  have no slot CLOEXEC bits and be independent of every inherited description.
  Only the issuing authority can supply this record. Neither request
  carries descriptors. The owner must release pending rights on terminal
  return, even if cancellation or peer exit prevented the lookup. The
  production issuer is still absent.

A premature read may return EAGAIN. Once Admit is consumed, a stale packet,
cancellation or timeout closes both channels and releases every retained
endpoint. A standalone Confirm is rejected. The comparison ends at Confirm.
It does not establish continuous stability through credential activation.

The supervisor uses pidfd_getfd for slots 0 through 2 and F_DUPFD_QUERY to
compare open descriptions across samples. On kernels without that fcntl
operation, KCMP_FILE compares the two local copies in the calling thread.
Permission errors remain fatal. Linux gives a duplicate its own
close-on-exec bit, so the original slot flag comes from the pinned child's
procfs fdinfo. The in-process supervisor uses the same sampler before
issue and during credential verification. Replies contain metadata only. The launcher and child must
be single-threaded at enrollment. Once the launcher starts workers, service
checks include the visible tracer of each launcher thread. Each exchange
retains both process pins and the observed launcher task directories until
the final check. Replacing a worker invalidates the sample even when the
thread count stays constant. The child must remain single-threaded for
these observations. A supervised credential commit also retains the exact
confirmation owner through unlocked verification and the task lock.

The installed service opens the listener and pins the selected images.
It still needs an independently authorized launch before it can use the
memory capture responder for an installed session. These
checks cannot prove absence of previously acquired observer handles or
continuous descriptor stability. Production restricted activation stays
disabled pending that evidence and guest acceptance.

## Ordinary Process-plan escrow

Trusted startup may select `escrowStandardPlans`; it defaults off. The native
fixture selects it independently in both startup and the supervisor launch
record. No guest RPC or received packet selects this mode. Fork channel setup
refuses this option until a separate child launch is qualified.

After Admit, Process duplicates its actual immutable `ExecStandardPlan` and
escrows those exact aliases before replying to the loader. Format 6 is a fixed
40-byte little-endian tuple: format, child PID, process identity, image sequence,
attempt, plan kind and open-slot mask. Rights follow ascending selected slots.
The ACK echoes the entire tuple and means only that escrow was retained.
This version accepts ordinary preservation plans; repair plans remain refused.

The sender uses the replacement owner's existing timed mutex and pinned peer.
It binds the exact plan, accepted Admit and shared lifetime owner. Accepted
replay requires that same retained plan and sends nothing; equivalent new
objects or expired owners cannot remint rights. Uncertain or cancelled sends
retire the channel. The first issuance precedes locked table classification,
so it uses existing alias/source-flag checks; full plan `status()` remains
mandatory during final locked publication.

The service derives the expected mask from its Admit observation, authenticates
and atomically retains the complete rights set, then holds the child while
checking aliases and sending the ACK. Confirm must match both Admit and the
retained escrow. Existing two-right packet entry points remain limited to two;
the explicit three-right helpers share the same ancillary-data cleanup.

When the supervisor delivers the initial image, deploy both peers together.
The release reply must carry `H` with the image. Sessions without image
delivery keep `A`. The ordinary loader resumes after Confirm to request
ExecComplete. The supervisor holds that continuation while the server
applies the ordinary DTAPE plan. Frames 12/13 request and acknowledge
the stop. Frames 14/15 confirm transaction completion and acknowledge it.
Both peers bind the preserved slot mask and attempt independently. The
supervisor compares against its own Admit descriptions before resuming.
A mismatch retires the child. Repair frames cannot satisfy this exchange.

This ordinary transport establishes issued-description identity. It does not
authorize a privileged source, reset observers, or enable restricted admission.

## Repair verification

Format 7 uses the same tuple with repair kind and three rights. Process checks
the classified table against Bind and the startup null owner before sending.
The supervisor must select repair independently, retain its own issued aliases
for that attempt and keep the Confirm stop. It checks the received descriptions
against those aliases and the inherited table on each ACK attempt and again
before resume. The received rights never supply authority.

Ordinary Admit and all Confirm requests retain format 3. Private stream
Admit uses format 16 for the component protocol. In the installed observed
user-command path the service independently selects the fixed command
from its verified generation and payload manifest. A set-ID candidate
requires format 17, a 40-byte Admit header followed by the little-endian
payload size, 32 digest bytes, UID, GID, mode and a zero reserved word.
The service compares all 96 bytes against its own selection before
issuing any rights. The response echoes the header. The server derives
its request from the immutable selected image and checks the same fields
on cached retries. No downgrade to the component protocol is accepted.
This compares payload and metadata, without granting execution authority
or asserting a unique pathname. Restricted checkout remains disabled.

With escrow and a held Confirm the service can select `IssueStartupStreams`.
Every open slot must match an independently pinned startup pipe and its direction.
The service issues fresh descriptions, preserves shared stdout/stderr and
uses the fixed null device only for ungranted, closed slots. Restricted escrow
expects three rights at Admit. The server checks the incoming set against its
own Bind table, pipe grants and startup null pin. Both sides verify that the
replacement set preserves the original alias relationships without aliasing
any inherited description.

The loader must run between Confirm and ExecComplete. After resuming Confirm,
the service can accept one authenticated completion stop request (format 8)
on the same replacement channel. It stops the exact continuation, checks
the retained descriptions, and replies while stopped (fixture format 9). The server
requires the current image, both observations and the same escrowed repair
plan. Neither message carries rights or authorizes credential publication.
The service retains the stop until the same server confirms publication
(format 10). It rechecks the held generation and descriptors before its
final acknowledgement (fixture format 11). Installed private repair requires
formats 18 and 19 respectively. Each 104-byte reply carries the repair frame,
the independently selected Admit command and the invoking UID and GID.
The server checks the retained executable, all six baseline IDs and clear
taint against the prepared plan. It rejects a shorter fixture reply.
ExecTransaction::withRepairStop sends
that notice only after the transaction finishes. An abandoned exchange
shuts down the channel and the service retires the target. A lost final
acknowledgement after publication is terminal, never a reason to reapply.
ExecComplete dispatches a selected supervised attempt through the blocking
worker. The worker retains the originating thread, image, process and
capture while the transaction pauses both callback domains. It rechecks
the pinned task before the final notice. Restricted admission remains
disabled. A worker compiled against the filesystem fixture does not prove
a live guest transition.

The closed-slot fixture runs the actual DTAPE credential implementation with
a pthread task container and modeled policy. It checks effective and saved
IDs, token notification, unchanged host IDs, refusal and lost acknowledgement.
This does not establish live guest execution or production authorization.

The native `repair-issued` case models the guest table. The `repair-pipes`
case exercises service issuance and real redirected I/O with a transport
fixture. The capture-receipt test separately covers the server plan. Production
must still bind both processes to the same trusted startup pipe grants and
maintain observer exclusion through credential commit.
