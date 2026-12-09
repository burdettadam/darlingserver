# Server startup filesystem ownership

`StartupFilesystem` completes the selected filesystem handoff in the actual
`Server` member initializer, before `WorkQueue` starts any workers and before
the constructor opens a client socket. The owner is move-only; a moved-from
owner is explicitly empty.

An empty Composefs capsule retains the existing legacy behavior: the original
`StartupDirectories` pair is moved intact, optional protected input is validated,
and the compiled catalog path is passed to the shared `InstallationDeclarations`
reader. An unavailable or untrusted legacy declaration set keeps its existing
explicit state. It does not become guest authority.

A populated capsule takes a separate branch. Its completed capture/drop and
independent policy/image binding are validated through the shared consuming
immutable-authority join. The owner creates a `PathContext` from that authority
and never opens the legacy catalog path. `legacyDeclarations()` is `Empty` in
this mode. The captured image already supplies its complete authored metadata
and image-local object keys; reinterpreting legacy lower identities as image
identities would be incorrect. Both protected-generation inputs cannot be
selected together.

The original waiting startup child is mandatory for selected mode. The owner
duplicates the guard's existing pidfd with close-on-exec, before `allowReady()`
releases the child; it never reopens a numeric PID. Initial process admission
checks that exact native PID and the retained pidfd's current lifetime. This
process identity is separate from image confinement: child exit does not poison
unrelated retained references to the selected image. Selected idle ownership
therefore includes one backing-root descriptor and one process pidfd, in
addition to the separately retained legacy directory pair.

An explicit initial-pipe profile can additionally prepare three channels through
`StartupComposefsChild::preparePipeStreams`. Preparation follows the native
identity drop and precedes Server construction. The waiting child receives and
installs its endpoints with `receivePipeStreams`; a bounded acknowledgment
completes that phase before the ordinary ready byte. Failed transfer or setup
retires the pending child and all newly prepared owners. The default startup
path does not request these channels.

Each prepared channel contributes one O_PATH identity pin and a supervisor-owned
peer endpoint. The pending inventory is consumed only after the first Process
table publishes successfully. No endpoint remains in StartupFilesystem, so
ordinary stream EOF and broken-pipe behavior depend on the actual endpoints.
The existing coordinator controls exercise real SCM_RIGHTS receipt, standard
slot collisions, aliases, EOF and failure cleanup without modeling selected
filesystem admission.

An opaque, shared process-local identity distinguishes this selected startup
owner from another owner, including another capture of equal policy/image bytes.
Only the actual selected constructor creates it. The closed Process adapter
receives a retained context from the Server-owned instance, rechecks live
Process/Thread admission, and uses the existing operation and permission core.
The identity token is provenance, not credentials or an access grant.

The existing mount namespace and Composefs repository locks remain externally
owned. Destroying this owner releases its references; it does not unmount the
view or invalidate references retained by a Process. Global activation gates
remain unavailable, and no public guest syscall or native-FD adoption interface
is added by this owner.

## Focused local controls

```sh
sh tests/run-startup-filesystem.sh
```

These compile the actual owner, shared reader, authority, coordinator and native
descriptor implementations. They exercise a real ordinary legacy catalog,
explicit guest metadata, protected-ancestry refusal, exact retained directory
identity, move and retirement behavior, unavailable startup modes, and refusal
to mix legacy startup with a real guarded child. No successful Composefs
capture is mocked or fabricated. Selected positive behavior uses the separately
owned native image/namespace profile with this same constructor. Full Server
construction, actual launchd execution and public guest routing have separate
qualification boundaries.

## Provenance

This reuses Darling's existing startup, metadata, immutable authority and Process
components plus the public Linux descriptor, pidfd and poll contracts. It
introduces no Apple API behavior, restricted source, new dependency or custom
permission engine.

Stream mechanics follow the public Linux [unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html),
[recvmsg(2)](https://man7.org/linux/man-pages/man2/recvmsg.2.html), and
[dup(2)](https://man7.org/linux/man-pages/man2/dup.2.html) contracts. No external
implementation code was copied.
