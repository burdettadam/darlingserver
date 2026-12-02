# Held read-only regular objects

`Filesystem::ReadableObject` extends the existing native
[filesystem-object foundation](filesystem-object.md). It gives a caller one
owned read-only regular-file reference for metadata, identity comparisons and
positioned reads. It is compiled into darlingserver but adds no RPC, guest
filesystem behavior, executable classification or credential transition.

## Interface and ownership

`pin(borrowedReadFd, output)` duplicates the input through `Object::pin`, using
the existing `FD` owner and atomic close-on-exec duplication. The caller must
keep the borrowed input open until the operation returns. The new reference
retains the opened object when a name is changed or unlinked, or the caller
closes and reuses its descriptor number. Failure leaves `output` unchanged and
does not consume the input. Replacing an output from its own borrowed descriptor
is supported: duplication finishes before the old owner is released.

The input must be an `O_RDONLY` regular file. `O_PATH`, writable descriptions and
other file types return `-EINVAL`; this internal input contract is not a new
Darwin exec error mapping. The helper never opens a pathname, reopens a procfs
descriptor link, upgrades access or changes the caller's file status flags. The
owned descriptor remains close-on-exec. Move construction and assignment are
nonthrowing ownership transfers using the existing descriptor-only move paths.

`nativeMetadata(output)` obtains fresh native observations through the held
descriptor, including the required mount ID. It inherits the foundation's
explicit error for unavailable required metadata. It neither caches ownership
nor promises that mutable metadata fields were sampled atomically.

`matches(borrowedFd, output)` duplicates and holds the other descriptor before
comparing native mount ID, device and inode. The caller keeps that borrowed
descriptor open until comparison returns. The other reference can be `O_PATH`:
matching object identity does not confer readability. This comparison is only
meaningful while both objects are held; it is not a persistent key across
restart, remount or copy-up.

`readAt(buffer, capacity, offset, bytesRead)` makes one native `pread`, preserving
the shared file offset. EOF and short reads succeed with their actual byte
count. Native errors are returned without retry. Unrepresentable native count
or offset returns `-EOVERFLOW`, and a null buffer with nonzero capacity returns
`-EFAULT`. The byte count changes only on success. The buffer follows native
I/O semantics; callers provide valid storage for its entire declared capacity.

All operations use zero or negative native errno, and failed metadata or
identity queries leave their output unchanged. The borrowed `descriptor()` is
available for a caller that retains the owning object throughout its operation;
that caller must not close, replace or change the owned descriptor's flags.

## Executable integration boundary

The current XNU `sys_execve` classifies bytes from an opened guest file but
closes it before checkout. The loader subsequently opens a pathname. The
vchroot resolver likewise returns a pathname after its fast path closes its
temporary `O_PATH` reference. This component does not change those paths or
claim to make them descriptor-preserving. It supplies the server-side reference
that a separately reviewed descriptor handoff can retain after receiving an
already-open readable file.

An open reference is **not immutable image contents**. Another permitted writer
can modify the same object, and native metadata can change. The fixture
deliberately confirms that such a modification is visible. A later verified
image/exec protocol must bind the bytes it accepts and maps through its actual
handoff, with any required content-stability mechanism separately justified.

Native owner, group and set-ID bits remain native observations. They establish
neither trusted installation origin nor guest-root ownership. No guest metadata
placeholder, owner remap, backend choice, persistent format or access grant is
introduced. Trusted executable guest ownership/mode still depends on the shared
query/mutation/access authority and its trusted lower-image provenance. The
existing `Process` remains the credential authority. This component does not
make an ordinary exec privileged or qualify the managed-exec transaction gate.

## Native verification

Run from the server component as an ordinary native user:

```sh
sh tests/run-readable-object.sh
READABLE_OBJECT_SANITIZE=1 ASAN_OPTIONS=detect_leaks=0 \
    UBSAN_OPTIONS=halt_on_error=1 sh tests/run-readable-object.sh
```

The full host build registers `darlingserver_readable_object`, using the same
fixture and actual production sources. Its 20-second CTest limit and
`FAIL|BLOCKED` result rule retain unavailable prerequisites as failures. The
standalone driver uses a private disposable directory and removes only that
directory. It makes no mount, identity or installed-runtime change.

All **58 checks pass** normally and with ASan/UBSan using native GCC 14.2.0 on
Linux 6.18.64 x86_64, UID/GID 1000. The registered CMake target builds and its
focused CTest invocation passes **1/1**. LeakSanitizer is disabled in this executor.
Coverage includes aliases, pathname replacement, last unlink, source and owned
descriptor reuse, movement/destruction, live metadata and content changes,
positioned and concurrent reads, unsigned offset/count bounds, native read/write
denial, actual close-on-exec replacement, and kernel `EMFILE` in a child with a
private descriptor limit. A test-only linker wrapper injects one `pread` `EIO`
to verify error preservation; other reads and every identity operation use the
real native interface. Missing required native support prints `BLOCKED` and
exits 2; it is never counted as a passing assertion.

Baseline server `4c6c93b349caae7735fd8b05c3daeb99193137f8` contains neither the
new header nor implementation. Compiling this fixture against the baseline's
actual filesystem-object/utility sources fails because those new files are
absent. This is an unavailable component, not a reproduced behavioral failure
of an existing API. To reproduce without moving the checkout:

```sh
baseline=$(mktemp -d)
for path in internal-include/darlingserver/filesystem-object.hpp \
    internal-include/darlingserver/utility.hpp \
    src/filesystem-object.cpp src/utility.cpp; do
    mkdir -p "$baseline/$(dirname "$path")"
    git show "4c6c93b349caae7735fd8b05c3daeb99193137f8:$path" > "$baseline/$path"
done
baseline_status=0
sh tests/run-readable-object.sh "$baseline" || baseline_status=$?
test "$baseline_status" -ne 0
rm -rf "$baseline"
```

These controls qualify the internal native component only. Actual client-to-
server descriptor transport, loader mapping, full candidate compilation and
guest credential/executable behavior require their own composed evidence.

## Provenance

Independently implemented from the existing Darling `Object`/`FD` abstractions
and the public Linux [open](https://man7.org/linux/man-pages/man2/open.2.html),
[F_DUPFD_CLOEXEC](https://man7.org/linux/man-pages/man2/F_DUPFD.2const.html),
[pread](https://man7.org/linux/man-pages/man2/pread.2.html) and
[statx](https://man7.org/linux/man-pages/man2/statx.2.html) contracts. The private
payload strings are original inert test data. No external implementation,
restricted material, Apple binary inspection, new dependency or undocumented
guest credential rule was used.
