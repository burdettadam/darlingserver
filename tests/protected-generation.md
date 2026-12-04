# Protected generation startup capture

`ProtectedGeneration` retains an explicitly selected production publication for
a future native server attachment. It is a distinct, move-only internal type;
it cannot be created from `PublishedGeneration`, passed to a development
authority constructor, or used to activate the production filesystem. Current
startup has no active production selector. The existing production activation
result remains `EOPNOTSUPP`.

The separate dormant [native transition factory](native-generation-transition.md)
now supplies a private capture path after effective/filesystem ID preparation
and before the final real/saved UID commit. It retains the same strict input
checks and does not expose an intermediate capsule. The all-root `captureAt`
API described below remains unchanged; its direct caller still owns the
responsibility for any later native transition.

## Capture and retained access

Trusted startup supplies both the publisher's canonical generation ID and the
exact SHA-256 of `generation.json`, independently of the borrowed directory.
`captureAt` accepts only actual native real/effective/saved UID and GID zero,
matching filesystem IDs, and a nondumpable process. These predicates are checked
before observing the caller-selected source. The proc observations require
actual procfs, complete identity UID/GID maps, and the same user namespace as
the procfs PID 1. User, mount and PID namespace descriptors are retained.

The source and every physical directory ancestor must be root:root on the
initially supported ext-family filesystems, with no group/other write bits and
an independently observed unmapped native mount. Every generation object is
checked on its retained descriptor. Generation directories are exactly native
0700, regular files exactly 0600, and symlinks retain their literal text. These
are supported-source observations, not general mount-namespace attestation or
kernel-enforced immutability.

The shared strict reader checks the complete schema, explicit root and per-path
guest metadata, exact input/catalog/payload digests, all native names and
topology, regular aliases and link counts, and bounded payload contents. It
publishes the capsule only after the complete graph and root-side ancestor
relationships have been rechecked. A production JSON marker cannot substitute
for native protection. Development input still requires the actual ordinary
owner and development-only markers, and its original full pathname
`revalidate()` behavior remains intact.

The capsule is captured in the single-threaded parent after the guest clone and
before native privilege drop. All retained descriptors are read-only or O_PATH
and close on exec. They are never returned to a client or exported from the
capsule. A populated capsule must not cross a later fork or a dumpable process
state. Close-on-exec alone does not prevent same-UID native inspection; every
post-drop observation/read and the startup handoff independently require the
same capture PID/namespaces, final ordinary real/effective/saved/filesystem IDs,
zero effective/permitted/inheritable capabilities, and `PR_GET_DUMPABLE == 0`.
Startup separately binds the intended final UID and GID.
These are current-state observations. A zero value at capture and use does not
prove uninterrupted protection: native effective/filesystem ID transitions can
reset dumpability. The future active capture/drop protocol must establish
continuous protection; neither this capsule nor the dormant handoff repairs a
dumpable populated state or claims retroactive containment.

`observeRetained()` uses only held-object fstat/statx, hashes and literal
readlink operations for the source. It does **not** reopen private directory
names or prove current pathname membership. Its confinement check separately
observes the current process's procfs namespace entries. `readRegular()` selects
an exact already-captured regular path, checks its captured content and object
observations, and reads at most 64 KiB without returning a native descriptor.
Failure preserves the caller's output. This is internal retained-object access,
not guest path resolution, permission enforcement, exec admission or a native
FD adoption protocol.

## Focused local controls

Run with the normal compiler, passing the root Darling checkout when using an
isolated server worktree:

```sh
CXX=clang++ sh tests/run-protected-generation.sh /path/to/server /path/to/darling
```

The fixture comes from the actual ordinary Python publisher. The public-type
controls cover invalid selection, empty-state behavior, real nonroot refusal
before source access, absence of type conversion/authority promotion, and the
inactive empty startup handoff. An isolated ordinary child checks real native
IDs, capabilities, namespace observations and dumpability transitions.

The private shared-reader controls bind the real development fixture to an
explicit ID/digest and exercise bounded partial/EOF reads, aliases, path and
offset rejection, output preservation, and actual payload mutation. A named-open
failure injection verifies that held-source observations and reads need no
pathname reopen while full development revalidation still reports denied
access. This driver includes the implementation only in its test translation
unit; it cannot create a populated `ProtectedGeneration` and does not replace
any native-root or protected-mount success predicate.

These controls do not qualify successful native-root capture, actual root-to-
ordinary retained access, guest execution, a complete CLI image, or production
runtime admission. Those require the supported native environment, a trusted
selector, and independent runtime integration. Large images retain references
to their complete object graph; full-image descriptor limits remain a separate
native qualification requirement. No guest ledger or broad log audit is part of
this focused test.

## Provenance

This component extends the project's existing complete-image publisher, strict
metadata parser, protected-installation predicates and native object API. It
uses the Linux procfs, openat2, statx/statmount, capability and dumpability
interfaces already used by those components. No restricted Apple source,
application-specific behavior or external implementation code was used.
