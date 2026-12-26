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

The dserver_external_supervisor static library implements the enrollment
side for an independent launch service. Construct one ExternalSupervisor per
launch with the previously recorded launcher credentials, expected child PID
and manifest, and owned pidfds for both processes. The service must own its
nonblocking listener and enable SO_PASSCRED before listening. When the listener
is readable, call SupervisorEndpoint::acceptReady. Call enroll once the accepted
connection is readable. Each attempt consumes the record, even
on refusal. The service owns the two returned channels through that session.

The external_supervisor host test forks a separate supervisor and uses an
inherited socket pair. It checks the actual packet sender and channel peers.
The library provides no listener installation, capture responder, or proof
that no earlier observer holds access. Its status check is a rejection
condition only. Keep the restricted activation gate closed without continuous
protection through credential publication.
