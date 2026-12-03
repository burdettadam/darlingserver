# Internal retained pathname selection and data operations

This component adds a pathname layer over the development filesystem authority.
It does not register with server startup, accept RPC credentials, adopt native
descriptors, or activate guest filesystem behavior. Production activation still
returns `EOPNOTSUPP`. Its controls use caller-owned native files and the real
record/opaque-handle implementation; they are not guest, package, privileged
installation, OverlayFS, APFS, or target-version qualification.

## Context and traversal

`PathContext` retains one authority's managed root and current directory.
Copying the context preserves those objects. `withCurrentDirectory` checks the
new directory with the operation's effective credentials and native search
permission, then publishes a new context. A failed update leaves its output
alone. Changing cwd does not change root or an earlier context copy. This is an
internal snapshot interface, not a guest `chdir` or `chroot` implementation.

`PathResolver` starts absolute paths at that retained root. Relative paths start
at cwd or an explicitly supplied retained dirfd. An absolute path does not
inspect an unused invalid, regular, or foreign dirfd. An actually used invalid
reference returns `EBADF`; a nondirectory base returns `ENOTDIR`.

The walk selects components in order. It does not lexically erase missing,
nondirectory, or denied components before `..`. Every directory actually
searched uses the current explicit credential input. `.` searches its current
directory. `..` searches its source directory, obtains the current recorded
parent, verifies that parent against the actual native object, and retains it.
At the managed root, `..` stays at that root. A slash-only path has no searched
prefix; it still validates the authority and credential input.

This deliberately differs from the existing component-name entry points.
Those entry points keep their conservative search check through the entire
managed ancestry. The new retained-directory helpers search only the directory
being traversed. Consequently an already retained cwd or dirfd remains usable
when an untraversed ancestor loses search permission. Walking an absolute path
through that ancestor still fails. No context stores a permission grant.

The authority keeps the current parent graph across managed rename, so a cwd or
dirfd moved from one parent to another gets the new parent for `..`. A cached
lexical parent stack would not provide this behavior. An empty directory that
has been removed can still be selected as retained `.` and inspected with its
zero logical link count. Its former parent is no longer recorded, so `..`
returns `EOPNOTSUPP`; it never invents a root relationship. This is an explicit
remaining compatibility limit of the record model.

## Symbolic links and final selection

The same iterative walk serves all consumers. Relative symlink targets start
in the retained containing directory; absolute targets restart at the managed
root. Targets are read from the selected retained link. No diagnostic pathname,
`/proc` name, host-export convention, or native privilege route supplies object
identity.

| `PathFinalSymlink` policy | Final symlink without a trailing slash | Prefix symlink or trailing slash |
|---|---|---|
| `Follow` | Substitute the target | Substitute the target |
| `Retain` | Return the link itself | Substitute the target |
| `Reject` | Return `ELOOP` | Substitute the target |

A trailing slash requires a directory. A link to a regular file therefore
returns `ENOTDIR`, including under `Retain` or `Reject`. A missing required
component returns `ENOENT`. `readlink` selects the link itself, then uses the
authority's retained-object readlink; a resolved directory is not a link and
returns `EINVAL`.

`PathSelection` contains a retained existing object and, where the final
component is a normal name, its retained parent and exact leaf. Root, `.` and
`..` do not manufacture a named leaf. Missing-final allowance can instead return
only a parent and name. It never skips a missing ancestor. Only
`AllowDirectory` permits a missing final component with trailing slashes, and
the selection keeps `requiresDirectory` for its consumer.

A missing selection grants no create permission. The consuming authority
operation must still check parent write/search, read-only policy, supported
kind/mode and atomic existence. This unit demonstrates actual creation at a
selected parent, but it does not add complete `open(O_CREAT)`, `mkdir`, link,
rename, unlink or flag/error-precedence adapters. In particular, a consumer
must choose its own final-entry rule; a generic follow selection is not an
implementation of exclusive creation or every namespace syscall.

## Operation-time object binding

The bounded consumers are recorded status, literal readlink, real-ID access,
and regular data opening. They use the general selector; status is not a
separate pathname rewrite or guest-owner overlay. Opened references support
the existing actual data read, write and truncate operations and their content
revision accounting.

The new `openRetained` authority operation takes the selected expected object
as well as the retained parent and leaf. Under one volume lock it rechecks
directory search and final permissions with the current credentials, resolves
the named object, compares the complete expected key, opens it without native
symlink following, and verifies the native key again before returning a data
reference. A different managed object returns `ESTALE`; a missing name returns
`ENOENT`. An ordinary managed replacement does not poison the authority. A
detected native/record disagreement still does. Outputs change only on success.

`access` uses real IDs during every traversed directory check and at the final
object. `open` uses effective IDs. Supplementary groups and owner/group/other
precedence remain in the existing authority helper. Access is an observation,
not an authorization token for a later open. Recorded permission cannot grant
native rights that the ordinary backing process does not have.

Already admitted data references keep their existing ownership semantics. A
name replacement does not retarget an old data reference, including after its
logical link count becomes zero. Tests read and write that retained native
object while independently reading the replacement name.

The volume lock serializes each authority operation. A multi-component walk is
not one namespace snapshot. Other managed operations may run between its
steps. The final-open identity comparison is a bounded refusal contract, not a
promise of an automatic retry or one target-version error for every concurrent
rename. Out-of-band native mutation remains outside the component contract.

## Explicit development limits

The implementation uses exact-byte names, one managed root, 255-byte component
names, a 4096-byte input/substitution budget excluding a C terminator, and at
most 40 symlink follows. Forty follows succeed if they reach an object; a
forty-first returns `ELOOP`. Repeated leading slashes use the same managed root.
These are explicit component choices permitted by the general pathname model,
not measured Darwin limits or APFS name-equivalence claims. Embedded NUL bytes
in the internal C++ string interface return `EINVAL`; guest pointer validation
and C-string copying belong to the future adapter.

An empty symlink target returns `ENOENT`, one of the choices allowed by the
pathname standard. Linux `symlinkat` will not construct an empty target in the
ordinary native fixture. That branch therefore has an explicitly labeled
language-only control calling the actual substitution helper; no fake native
link or substituted `readlink` success is counted as a native observation.

Directory data opens, symlink data opens, `O_SEARCH`, altered process roots,
mount traversal, unmanaged namespaces, file-descriptor tables, fork/dup,
timestamps, ACLs, flags, full guest stat layouts, mmap and exec are not provided.
The existing strict component namespace mutations have not been relabeled as
complete retained-cwd mutation adapters. Trusted-generation admission, backing
capability, immutable publication and complete authenticated adapters remain
requirements before production activation can be considered.

## Controls and baseline distinctions

Run `sh tests/run-filesystem-path.sh`. It compiles the real implementation with
C++17, warnings as errors, pthreads and the existing libcrypto dependency. Each
native test uses its own ordinary temporary directories and a 60-second alarm.
Missing native opaque handles print `BLOCKED` and exit 2; there is no inode,
pathname, mount or identity stand-in fallback.

The context driver exercises root/cwd/dirfd ownership, actual reads, permission
changes, current parents after rename, orphan disposition and clean shutdown.
The resolver driver exercises link policies and limits, denied/missing prefixes,
real/effective credentials, selected-object replacement, actual data writes and
truncate, creation from a selected parent, read-only and poisoned authority.
Six resolver controls are language-only checks of the real substitution
helper. The resolver test includes the actual resolver source exactly once to
reach that helper; it does not copy its algorithm into a fixture.

The first candidate passed 46 context and 107 resolver controls. Four additional
context controls then made an explicit same-fixture contract comparison. The
current 50 context and 107 resolver controls passed under ASan/UBSan; leak
scanning was disabled and is not claimed. The unchanged authority runner also
passed its original 204 controls after the two low-level open/access bodies
were shared with the new route.

The actual CMake configuration builds and registers
`darlingserver_filesystem_path_context` and
`darlingserver_filesystem_path_resolver`, each with a private temporary fixture,
a 60-second timeout and `FAIL|BLOCKED` failure markers. Both registered tests
passed, retaining all 157 current controls. `tests/run-host.sh filesystem_path`
is the single aggregate dispatcher to the standalone runner. No production
server target or startup route is added.

The exact published baseline is
`46ca29cc770a4b3866ac5b885e122ad2891343f2`. The shared contract fixture compiles
against its original authority/records/utility source and headers. Three native
prerequisites and two original-contract checks pass; the two new retained-route
expectations fail with actual `open=-13` and `access=-13` (`EACCES`), for 5/7.
The same fixture's new route passes those expectations while also confirming
the unchanged legacy refusal. This is a deliberate interface extension from a
documented conservative API, not evidence that the old API violated its stated
contract. No missing-new-API compilation failure is described as a reproduced
runtime failure.

The machine receipt records commands, exact source hashes, raw logs and result
counts in `tests/filesystem-path-results.json`. No full server build, full CI, native-root installation, guest session,
package execution or held lifecycle/native-pool/libkqueue work is included.

## Public-contract provenance

All implementation here was authored from the public contracts and this
project's existing public-fork abstractions. No restricted Apple implementation,
binary analysis, external implementation code, new host export or privileged
route was used. Root approved this bounded architecture and its explicitly
unqualified policies under the user's continuing development authorization on
2026-12-03.

* [POSIX.1-2017, 4.13 Pathname Resolution](https://pubs.opengroup.org/onlinepubs/9699919799/basedefs/V1_chap04.html#tag_04_13)
  supplies root/cwd/dirfd starts, ordered components, dot/dotdot, trailing
  directory requirements and symlink substitution/final-link distinctions.
* [POSIX.1-2017 open/openat](https://pubs.opengroup.org/onlinepubs/9699919799/functions/open.html)
  supplies retained-dirfd operation scope and final no-follow/exclusive-create
  distinctions. This component implements only the regular existing-data
  consumer, not the complete flag surface.
* [POSIX.1-2017 access/faccessat](https://pubs.opengroup.org/onlinepubs/9699919799/functions/faccessat.html)
  explicitly includes real IDs in traversal checks. Its rationale also states
  that relative access does not depend on absolute reachability above cwd or
  dirfd; this settles the new route versus the old whole-ancestry policy.
* Apple's archived [open(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/open.2.html),
  [access(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/access.2.html),
  [stat(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/stat.2.html),
  and [readlink(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/readlink.2.html)
  provide the public search, effective/real-ID, final-link and refusal contracts.
  Their historical metadata prose is not used to invent a current guest stat
  layout or symlink ownership rule.
* Apple's archived [chdir/fchdir(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/chdir.2.html)
  establishes retained cwd and directory search behavior. The archived
  [chroot(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/chroot.2.html)
  was reviewed to identify altered-root behavior that this single-root
  component does not implement.

The prior Darling `vchroot_userspace.c` and `vchroot_expand.h` interfaces were
reviewed for integration boundaries, especially retained native selection
versus diagnostic paths. Their native host-export and compatibility-prefix
behavior is neither imported nor activated by this recorded-authority layer.

The pathname enum is `PathFinalSymlink`, distinct from the existing native
`Filesystem::FinalSymlink` used by `filesystem-object.hpp`. The context test
includes both headers and checks their distinct types and enum members at
compile time. The original naming collision and its separate correction are
recorded in `filesystem-path-enum.md`; the earlier component receipts remain
historical evidence for their original source.
