# Installation declaration reader and object binding

The server now reads the ordinary installation's partial guest metadata catalogs
after receiving its captured startup directory references. This connects the
producer to a production consumer while retaining the boundary between a
declaration and admitted filesystem authority.

## Input and publication

InstallationDeclarations::load takes the captured installed-lower reference
and the compiled ordinary-install share/darling/guest-metadata path. It neither
reads a guest-supplied path nor uses a client vchroot to select the installation.
Rootless, NonRoot, other backends and unavailable startup captures produce
StartupUnavailable; an absent or rejected catalog produces Unavailable with
its native error. Ordinary server startup remains unchanged on either failure.

The reader accepts exactly the producer's format-1 schema, including partial
coverage and runtime_admitted=false. UID/GID and mode must be explicit;
native metadata supplies no defaults. Unknown, duplicate or missing fields,
invalid physical names, nonprintable strings, numeric coercions, unsupported
versions and an assertion of admission are rejected. Component names follow
the producer's CMake-compatible grammar, including case-insensitive false
constants and the case-sensitive -NOTFOUND suffix.

Limits are 128 component files, 4,096 declarations in total, 64 MiB of catalog
bytes, 4,095 bytes per path/target and 64 physical path components. Catalog
files must be regular non-symlinks on their directory's mount, named exactly
after their component with a .json suffix. Unexpected directory entries reject
the snapshot. File reads are bounded and compare native size/timestamps/identity
before and after reading; this detects ordinary concurrent changes, not
adversarial immutability or a transaction spanning all files.

All component catalogs are parsed before publication. Duplicate physical names
and non-directory ancestors are rejected across components as well as within
one file. No partial candidate replaces a previously loaded snapshot on error.
The snapshot retains an independent path-only lower descriptor and immutable
parsed declarations. It does not keep one descriptor open per declaration.

## Binding

The bind operation finds an explicitly declared physical lower name and resolves
it against that retained lower with openat2. Intermediate symlinks, magic-link
traversal, escaping names and mount crossings are refused, with no weaker
fallback. The final object is retained as O_PATH | O_NOFOLLOW | O_CLOEXEC;
its native type must match the declaration. A symlink's literal text is read
through that same held descriptor and must match its explicit target. The
target is never opened or normalized by this reader.

A returned DeclaredObject keeps its object and declaration together.
Comparisons use mount/device/inode only while both native references are held.
Rename, pathname replacement and unlink cannot redirect an already returned
reference. A subsequent bind can observe a newly installed object at the same
name; this is explicitly not generation continuity. Native owner, group and
mode observations never replace the declaration's intended guest values.

## Authority still required

**Loaded and a successful bind are inputs to future admission, not permissions.**
This change does not authenticate catalog contents, select a durable installation
generation, classify a merged object as lower-origin, label a pre-existing
prefix, reconcile conflicting hard-link declarations, preserve metadata through
copy-up, implement a host identity projection or authorize any filesystem
operation. Catalog enumeration is not one atomic installation transaction.
Native contents and modes may change while object references remain open.

No stat/getattrlist conversion, access/open check, creation/mutation operation
or set-ID decision consumes these declarations as authority. These paths still
require one coherent source and operation contract before activation. This
reader preserves the accepted decision that installation supplies the intended
guest UID/GID/mode.

## Focused native controls

Run from a composed root checkout with its server submodule:

    CMAKE=/absolute/path/to/cmake sh src/external/darlingserver/tests/run-guest-metadata.sh

The driver compiles the actual parser, reader, Object/FD and startup-reference
implementations. It uses private ordinary-user files, links and directories,
and an existing /proc mount boundary; it creates no privileged mount and runs
no guest. It also generates a catalog through the actual root CMake producer and
feeds its bytes to the actual server parser.

Controls cover schema boundaries, component disagreement, invalid catalogs,
failure atomicity, FIFO/nonblocking rejection, borrowed descriptors, retained
links, hard links, rename, replacement, open-unlinked objects, unavailable
startup, move semantics and actual mount-crossing refusal. Set
GUEST_METADATA_SANITIZE=1 for the same implementation with ASan/UBSan. CTest
registers it as darlingserver_guest_metadata; the root acceptance cohort
requires this name in addition to all previous names. It supplies host evidence
only, never a guest qualification result.

## Provenance

The input contract is the project's authored
cmake/darling_guest_metadata.cmake schema and the user's explicit metadata
source decision. JSON syntax was checked against
[RFC 8259](https://www.rfc-editor.org/rfc/rfc8259).
Descriptor resolution and literal-link behavior follow the public
[openat2](https://man7.org/linux/man-pages/man2/openat2.2.html) and
[readlinkat](https://man7.org/linux/man-pages/man2/readlink.2.html) contracts.
No external implementation was copied, and no restricted Apple material was
used. No undocumented Darwin credential rule is introduced.
