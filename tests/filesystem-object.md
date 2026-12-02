# Pinned filesystem objects and mount domains

`src/filesystem-object.cpp` supplies an internal native building block for a
future shared filesystem broker. It is compiled into darlingserver, but no RPC,
guest filesystem adapter, ownership report, permission decision, or launcher
registration activates it in this change.

## Contract

`Filesystem::Object::pin` duplicates a borrowed descriptor with close-on-exec.
The caller keeps the input valid until duplication completes; subsequent reuse
of the caller's descriptor number does not retarget the owned reference. The
existing `FD` class owns its lifetime. A metadata query uses `statx` with
`AT_EMPTY_PATH` against that reference and requires the requested result fields,
including the mount ID. Values are native observations, not guest owners or a
claim that all mutable fields were sampled atomically.

`MountDomain::capture` accepts a directory only when the kernel reports that it
is a mount root. Its descriptor remains open for the domain's lifetime. Mount
membership compares kernel mount IDs while both references are held. The ID is
never persisted; it is not an object key across remount, restart or overlay
copy-up. Device/inode values likewise remain observations, not a selected
persistent metadata format.

Membership alone grants no access and does not classify an object as managed.
A same-filesystem sibling can belong to the same mount while remaining outside
the directory supplied to an operation. A plain copied prefix cannot masquerade
as a separate mounted domain. The helper neither labels an arbitrary mount
trusted nor identifies its backend from configuration or a pathname. Trusted
startup registration, exported-host handling and plain-copy support remain
separate integration work.

`MountDomain::openAt` resolves an existing relative name beneath a pinned
directory on that mount. It uses `openat2` with `RESOLVE_BENEATH`,
`RESOLVE_NO_MAGICLINKS` and `RESOLVE_NO_XDEV`, and returns an owned close-on-exec
`O_PATH` reference. Following the final symlink is explicit; no-follow can retain
the symlink itself, including a dangling link. Absolute names, symlink escapes,
escaping parent traversals, and mount crossings fail; an internal `a/../b`
traversal that stays beneath the supplied directory is permitted. This native
operation does not replace vchroot's guest case lookup or guest absolute-symlink
semantics.

All methods return zero or negative native errno. Failed operations leave
outputs unchanged. Missing syscalls or required metadata produce an error;
there is no unconstrained lookup or pathname-based classification fallback.
Kernel errors, including transient constrained-resolution errors, are retained
for the caller to handle rather than retried with weaker constraints.

## Integration boundary

No ownership/access behavior is enabled. A future broker must obtain the
appropriate `Process` credential snapshot for each operation, apply guest path
search and target permissions, and perform the operation on the same resolved
object. It must also preserve native host access limits. `O_PATH` itself is not
permission to read or modify file contents.

This component holds no guest credentials, owner projection, metadata cache or
persistent records. It does not select a backend or label image objects from
their paths. Trusted installation metadata, shared query/mutation/access
behavior, copy-up identity, and migration remain outstanding before guest
ownership can be activated. The existing failed guest acceptance cases remain
required and unchanged.

## Native verification

Run the real descriptor fixture as an ordinary native user:

```sh
sh tests/run-filesystem-object.sh
FILESYSTEM_OBJECT_SANITIZE=1 ASAN_OPTIONS=detect_leaks=0 \
    UBSAN_OPTIONS=halt_on_error=1 sh tests/run-filesystem-object.sh
sh tests/run-filesystem-capabilities.sh
```

The full build registers the same fixture as `darlingserver_filesystem_object`.
It uses a private directory and already-existing native mounts; it creates no
mount or namespace, changes no native identity, and removes only its own fixture.
Required kernel features or mount controls that cannot be established print
`BLOCKED` and exit 2. They are not skipped or counted as passing controls.

`darlingserver_filesystem_capabilities` separately compiles the actual component
with five groups of syscall/UAPI declarations removed through test-only
preincluded headers. All five controls pass, checking the required `ENOSYS` or
`ENOTSUP` result, untouched output and retained borrowed descriptor. This tests
the compile-time absence paths; it does not claim execution on five older
kernels. The production source treats `linux/openat2.h` as optional, and missing
mount-root declarations remain unknown rather than becoming a guessed match.

The fixture covers native metadata, hard links and followed/unfollowed aliases,
same-filesystem sibling and absolute-path escapes, malformed inputs, dangling
and looping links, mount crossings, procfs magic links, native search denial,
descriptor reuse, rename, last unlink, close-on-exec and owned/borrowed lifetime.
Native ownership, mode and invoking identity remain unchanged by the component.

Before the implementation existed, this new fixture could not link/build
because `src/filesystem-object.cpp` was absent. That is an unavailable component,
not an executed behavioral regression. After implementation, all 46 assertions
passed on Linux 6.18.64 x86_64 as an ordinary UID 1000 process, both normally and
with ASan/UBSan. LeakSanitizer was disabled in this executor. No Darling guest
was run by this fixture; these results do not qualify guest ownership or sudo.

## Provenance

Independently implemented from the public Linux
[open](https://man7.org/linux/man-pages/man2/open.2.html),
[openat2](https://man7.org/linux/man-pages/man2/openat2.2.html), and
[statx](https://man7.org/linux/man-pages/man2/statx.2.html) API descriptions and
the existing Darling `FD` utility. Native system headers supply Linux UAPI
declarations. No external implementation, restricted Apple material, Apple
binary inspection, new dependency, or guest compatibility quirk was used.
