# Retained pathname mutations

The internal pathname layer now connects exclusive creation, metadata changes,
truncation, hard links, rename and removal to the existing recorded filesystem
operation layer. Relative inputs start at a retained cwd or directory reference;
absolute inputs start at the same managed root. Each operation uses its current
explicit credential snapshot. These interfaces do not authenticate a process or
activate the component for guest use.

## Shared operations and selected identities

`FilesystemAuthority` keeps the existing `create`, `link`, `rename` and `remove`
signatures and their conservative whole-ancestry admission policy. Their mutation
bodies are shared with new explicitly named `*Retained` entry points. The new
routes search their retained parent and check its current write/search policy
under the same volume lock that protects the native mutation and record update.
They do not search an ancestor that the supplied pathname did not traverse.

An open cwd or directory reference survives a managed rename. Revoking search
permission on its old ancestor does not revoke permission to use that retained
directory, while an absolute path through the denied ancestor still fails.
Changing the retained directory's own permissions takes effect on the next
operation. A removed empty directory refuses creation before staging begins.

Retained link, rename and removal also receive the selected source object. Rename
receives the selected destination, where an empty reference explicitly means the
name must remain absent. Under the volume lock, the code compares those selections
with the current native objects and recorded edges. A managed replacement or
disappearance returns `ESTALE` before native mutation; a foreign expected reference
returns `EBADF`. These selections are identity constraints, not permission grants.
Exclusive creation and link retain their existing atomic `EEXIST` check.

This reuse retains the existing logical-link accounting, explicit guest metadata,
native data descriptors, content revisions, set-ID clearing rules, bounded graph,
staging, record publication and failure withdrawal. A failure after a possible
native mutation still poisons the component and withdraws reads and subsequent
mutations. The new pathname methods do not export native descriptors.

## Path consumers

| Consumer | Final object and mutation policy |
| --- | --- |
| `create` | Exclusive regular-file, directory or literal-symlink creation; an existing final link returns `EEXIST` |
| `chmod` | Caller chooses final follow, retain or reject; the existing literal-symlink chmod refusal remains |
| `chown` | Caller chooses final follow, retain or reject; ownership is changed in the selected shared record |
| `truncate` | Opens selected regular data for writing through the existing checked path and uses its accounted truncate operation |
| `link` | Source final-link policy is explicit; destination is a literal absent name |
| `rename` | Both final names are literal; source and destination identities are rechecked together |
| `remove` | Literal final entry; explicit regular-entry versus directory removal |

Namespace consumers split only the final lexical component. The prefix still
uses the common resolver for cwd/dirfd selection, search permissions, dot/dot-dot,
symlink expansion and loop limits. The literal leaf and trailing slash bytes
remain reserved in the full expansion budget. This is separate from ordinary
stat/open-style traversal, which intentionally follows a directory symlink before
a trailing slash.

A trailing slash on an existing literal namespace leaf requires a directory; it
cannot redirect rename or removal through a final symbolic link. Exclusive
directory creation permits a missing trailing directory. Rename with a trailing
destination requires an existing directory. Root and dot/dot-dot are never
invented as mutable leaf names. The new rename route also checks write permission
on source and replacement directories, following the documented Darwin rule;
the legacy component-name route remains unchanged.

The component retains its explicit development limits and incomplete API scope:
exact-byte names, fixed pathname and graph bounds, no ACL or mount routing, no
full open-flag interface, no raw descriptor adoption, and existing unsupported
special creation/mode cases. Its errors are negative internal errno values, not
an assertion that every guest syscall adapter is implemented.

## Actual controls

The new `filesystem_path_mutation_test.cpp` links the actual authority, record,
path-context and path-resolver translation units. Each scenario runs under both
explicit native handle profiles. Successful captures and filesystem operations
use the real native ABI and caller-owned private files; no successful native
handle or mutation is manufactured by the fixture. The existing `Faults` interface
injects a record-write error in one negative test after actual native rename.

| Execution | Result |
| --- | ---: |
| Dedicated ordinary driver | 143/143 |
| Dedicated ASan/UBSan driver, leak scanning disabled | 143/143 |
| Existing records/account/authority/path-bound drivers | 204/204 |
| Existing path-context/resolver drivers | 157/157 |
| Existing explicit native profile driver | 104/104 |
| Actual registered CMake/CTest target | 1/1, executing all 143 controls |

Controls include actual data creation and truncation, metadata visibility through
hardlink aliases, retained unlink, cwd/dirfd use after rename, absolute operands
with invalid relative descriptors, final links, exact path bounds, sticky and
read-only checks, both destination-presence expectations, unchanged record bytes
after refused mutations, failure withdrawal, and clean close/resume.

The source baseline is `b78e14942b8f7701d64b3540b5edbbc8d8e594ea`. The initial
unpublished candidate passed its 135 controls. Review found that its namespace
prefix selection did not reserve the removed leaf in the symlink expansion budget.
The extended driver against those exact initial source files passed 137/139, with
one failed overflow refusal per native profile. The corrected candidate passed
139/139, then 143/143 after adding absolute/relative descriptor coverage. The
original candidate, first driver, extended failing driver and logs are retained
in the root composition's evidence. No failing control was weakened or removed.
The first CMake invocation found no `cmake` in `PATH`; the subsequent actual target
used the already available native CMake binary. That setup failure is retained.

Run the focused standalone control:

```sh
sh tests/run-host.sh filesystem_path_mutations
FILESYSTEM_PATH_MUTATIONS_SANITIZE=1 ASAN_OPTIONS=detect_leaks=0 \
  sh tests/run-host.sh filesystem_path_mutations
```

The target is `dserver_filesystem_path_mutations_test`; its CTest name is
`darlingserver_filesystem_path_mutations`. All prior production tests remain.

## Provenance and qualification boundary

The policy uses public interface documentation and this project's existing code:

- Apple archived manuals for [mkdir](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/mkdir.2.html), [symlink](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/symlink.2.html), [rename](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/rename.2.html), and [rmdir](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/rmdir.2.html).
- Apple archived manuals for [chmod](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/chmod.2.html), [chown](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/chown.2.html), and [truncate](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/truncate.2.html).
- The published POSIX interface text for [mkdir/mkdirat](https://man7.org/linux/man-pages/man3/mkdir.3p.html), [link/linkat](https://man7.org/linux/man-pages/man3/link.3p.html), [rename/renameat](https://man7.org/linux/man-pages/man3/rename.3p.html), and [unlink/unlinkat](https://man7.org/linux/man-pages/man3/unlink.3p.html).

Only API contracts were used; no external implementation, restricted Apple
material, private macOS source, binary inspection or application-specific behavior
informed this change. No dependency was added.

The supplied credentials remain an internal explicit input. Authenticated server
requests, public guest adapters, native descriptor adoption, trusted-generation
admission and complete normal-image installation remain separate work.
`productionActivationStatus()` still returns `-EOPNOTSUPP`. These local component
controls establish no linked-server, mounted-backend, guest, saved-ID, sudo or
package-lifecycle qualification.
