# Selected startup attachment to Process

`process-startup-filesystem.cpp` connects the Server's already selected immutable
context to the existing Process operation core. It adds no filesystem RPC,
credential authority, descriptor transport or permission implementation.
`DevelopmentHandle` remains an internal tuple, with no correspondence to a
native or Darwin descriptor. Production activation continues to be unsupported.

## Closed origin and registration

The parent startup code has already cloned the initial native child and adopted
its waiting pidfd before it opens the protected installation. `StartupFilesystem`
duplicates that exact pidfd while the child is still waiting. It retains the
original native PID, the actual captured immutable authority and a private shared
identity. Neither a request field nor a caller-supplied `PathContext` can substitute
another initial process or filesystem origin.

The existing `Call::callFromMessage` validates the managed message envelope and
SCM UID, registers the Process with the native PID reported by SCM credentials,
initializes its task credentials, installs its lifetime monitor, and registers
the Thread. An existing Process's native PID must match the message's native PID
before Thread registration. The registered Thread must belong to that Process.
`Call::Checkin` then invokes `Server::attachStartupFilesystem(thread)` before
`notifyCheckin`. A refused selected attachment therefore cannot consume a pending
fork check-in or wake its parent. Legacy startup returns success without creating
an attachment and keeps the existing check-in behavior.

The private Process join requires the same live task, Process lifetime descriptor
and exact registered Thread used by ordinary filesystem admission. It locks the
Process and Thread together with the existing deferred-lock pattern. First
attachment requires both the native main-thread ID and the namespace main-thread
ID, no constructor-bound fork state, no prior managed exec attempt and no prior
attachment epoch. Outside these locks, the retained original child's pidfd must
still be live and its native PID must equal this Process's native PID. Thus a
reused numeric PID, a descendant or a guessed namespace PID is insufficient.

This authenticates the Process through the existing managed transport and binds
its initial main Thread through native discovery and exact registry membership.
It does not establish independent per-message kernel caller-thread credentials.
That remains a separate boundary for future public operations.

## Preparation, repetition and lifecycle

The shared authority revalidates its selected root and current confinement before
returning the private context. `ProcessState::prepare` validates root and cwd and
allocates the existing bounded table outside Process and Thread locks. The new
join imports no host descriptor and performs no root lookup from a supplied path.
Publication rechecks Process/Thread lifetime, the exact registered Thread identity,
the managed exec sequence and attachment sequence under the paired locks.

A repeated check-in with the same private startup identity preserves the entire
current session. It does not reset cwd, per-thread cwd, serials, open descriptions,
cursor positions or descriptor flags. Concurrent initial check-ins can acknowledge
the one session already published for that same origin. An unrelated development
attachment or a different startup owner is never silently replaced. A delayed
candidate after an intervening checkout, including a cancelled one, is refused.

The optional initial pipe profile seeds three channel entries in that same
candidate table before publication. Its startup guard creates each `NativePipe`
and transfers only the child endpoint through the existing readiness socket.
The child installs stdin/stdout/stderr before its loader exec and acknowledges
completion before the parent constructs Server. The standard slot numbers are
installation destinations; retained pipe identity and the authored read/write
direction determine later classification, including aliases in other slots.
No caller-provided stream is imported. Startup drops its pending inventory
reference after the first successful Process publication; repeated check-in
preserves that table, and Process/image retirement releases its identity pins.
The supervisor alone owns the opposite endpoints. Server keeps no reader or
writer that could postpone EOF or EPIPE.

An independently configured initial-image profile also carries one native
memory-capture channel. `InitialImageMemoryCapture::prepareChannel` checks its
exact sequenced-packet peer and enables credentials before the initial child
is cloned; that child closes its inherited copy. After the ordinary identity
drop, `StartupComposefsChild::prepareImageMemory` retains the one-shot channel
for the same guarded child. This admission requires the explicit
`proc_mem.force_override=never` kernel policy. The trusted supervisor must
independently verify the original child and its actual post-exec loader before
opening that child's native memory. It cannot supply an arbitrary PID selected
by a guest request.

First check-in awaits the capture through the existing accepted-work mechanism.
The format-1 request binds the exact native child, Process eternal ID and image
sequence zero. The reply must echo that binding, carry the expected sender
credentials and exactly one write-only, close-on-exec proc-memory descriptor.
The channel closes before the retained owner is published. Filesystem state
and the owner publish together only after the final ordinary lifetime checks;
check-in cannot report success earlier. A refused or abandoned capture cannot
be retried to choose a replacement image. Concurrent preparation retains only
a weak cache of a completed capture until a live candidate or Process owns it.

Repeated check-in keeps the current owner. Process death or image replacement
withdraws its publication under the Process lock and releases the moved
reference after unlocking; a previously accepted worker can retain the old
address space until completion. The native memory FD remains
bound to that address space across a Linux exec, without reopening by PID.
This profile adds no later selected fork/exec admission, destination mappings,
arbitrary imported descriptors or additional capture requests. The observation
helper in `retained-image-memory-fixture.hpp` exposes the actual binding and
memory device/inode plus a weak lifetime for the hosted receipt; observing it
does not create an owner or prove guest delivery.

The selected context is read-only. Its zero mask field is an unused internal
value, not an imported guest umask. Guest umask still uses its existing native
route; the internal startup-bound umask method returns `EOPNOTSUPP` without
writing its previous-value output. Regular-file creation, mkdir and symlink
return `EROFS` before using a creation mask. Other metadata and data mutations
remain subject to the shared immutable authority. Task real/effective IDs and
Process supplementary groups are sampled by the existing operation selector on
each read/open/path operation, so attachment does not freeze credentials.

The development detach method refuses startup-bound state. Process death and
the existing exact successful exec completion retain their normal retirement
rules. Successful exec preserves the Process context and surviving open
descriptions while retiring close-on-exec entries and predecessor Thread cwd
overrides. Repeated post-completion check-in can preserve that same origin;
pending checkout or active replacement still refuses admission.

The current native fork protocol does not carry the coherent Process filesystem
snapshot. The new join refuses fork-child attachment and the dormant development
fork reservation refuses startup-bound captures. It does not fabricate a fresh
child cwd, mask or descriptor table. Enabling descendants requires an actual
authenticated fork-boundary join and complete descriptor inheritance.

## Verification boundaries

The existing Process component tests still compile `process-filesystem.cpp` and
the shared credential/path/authority implementation. The startup join lives in
a separate translation unit so those ordinary development controls do not need
to link a protected startup owner or manufacture one from a development context.

`tests/run-exec-attempts.sh` compiles the actual `Call::Checkin` body with a bounded
Server selection seam. Its controls verify that a selection error is returned
before a pending fork transition changes or wakes its parent, that the exact
registered Thread reaches the Server, and that an expired caller never reaches
selection. The existing legacy fork/exec controls continue through an inert
Server selection. These controls prove handler ordering, not protected capture
or a linked Server runtime.

The native selected-image fixture must construct `StartupFilesystem` from the
actual capture and waiting-child guard, exercise the actual new Process method,
and retain the existing real backing/confinement controls. A linked Server test
must separately exercise the generated check-in and credential protocol with
actual registry, Thread and task initialization. An internal observer's successful
open/read through that Process is still not a Darwin `open`/`read` syscall result.
The guest wrappers continue to use native descriptors. Public activation needs
coherent descriptor allocation/classification, origin selection, dup/close,
fork/exec, import/export and mappings; the internal tuple must never be exported
as if it were a guest descriptor or an unrestricted native file descriptor.
