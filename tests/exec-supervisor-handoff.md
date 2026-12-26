# Protected startup enrollment

The optional DARLING_COMPOSEFS_EXEC_SUPERVISOR build setting requires a fixed
DARLING_COMPOSEFS_INSTALLATION_ROOT. It defaults to OFF. When enabled, failure
to enroll retires the waiting child. The current installation formats continue
to disallow guest credential activation.

After dropping native privileges, the server connects to the pinned native
/run/darling/exec-supervisor.sock inode. Its parent directories must be
root-owned and writable only by root. The root-owned socket must allow the
dropped launcher to connect without granting world write access. The listening
process and both returned channels must identify the same live supervisor
with native UID and GID zero. An independent socket activator with a different
PID does not meet this requirement.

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
   The enrollment connection closes after this exchange.

The [standalone enrollment tests](exec/README.md) exercise the exchange
with an unprivileged peer. They do not install a service or qualify native observer exclusion.
A clean tracer and thread check cannot rule out previously granted access.
Integrated acceptance still requires the production supervisor, the required
nonforcing memory policy, protected guest startup, and real sudo and PAM checks.

## Service integration

The `dserver_external_supervisor` library implements enrollment and replies
for the three standard descriptors. Construct one `ExternalSupervisor` per
independent launch record, with previously recorded launcher credentials,
child PID, manifest, and retained pidfds for both processes.

The service owns its nonblocking listener and enables SO_PASSCRED before
listening. Use `acceptEnrollment` on a dedicated listener, or `enroll` with
an already accepted connection. Both paths share one deadline capped at
15 seconds. Cancellation, timeout and refusal consume the record. Serialize
all calls for a session.

## Capture lifetime

The launcher retains the connected peer pidfd alongside each authenticated
memory descriptor. Both initial and replacement capture use one transaction
implementation. Cancellation before the first send leaves the channel usable.
After an uncertain exchange the channel is retired. An exact cached receipt
can survive socket closure while the child and original peer are still alive.
Credential validation rechecks the memory receipt even when the profile does
not request descriptor metadata.

## Descriptor requests

After the service has independently established the replacement image and
phase, call `respondStandards` with that binding on a readable replacement
channel. The supervisor checks the sending process, exact request and phase
order. A confirmation must refer to the last admitted image. A new admission
must advance the sequence without changing the process identity. A premature
read can return EAGAIN. A malformed or stale request closes both channels.

The supervisor uses pidfd_getfd for slots 0 through 2 and F_DUPFD_QUERY to
compare open descriptions across samples. Linux gives a duplicate its own
close-on-exec bit, so the original slot flag comes from the pinned child's
procfs fdinfo. Replies contain metadata only. The launcher and child must
be single-threaded at enrollment. Once the launcher starts workers, service
checks include the visible tracer of each launcher thread. Each exchange
retains both process pins and the observed launcher task directories until
the final check. Replacing a worker invalidates the sample even when the
thread count stays constant. The child must remain single-threaded for
these observations. A supervised credential commit also retains the exact
confirmation owner through unlocked verification and the task lock.

The service owner still has to install the listener, establish image
authority independently, and supply the memory capture responder. These
checks cannot prove absence of previously acquired observer handles or
continuous descriptor stability. Production restricted activation stays
disabled pending that evidence and guest acceptance.
