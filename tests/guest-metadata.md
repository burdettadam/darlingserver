# Installation declaration snapshots

The production server consumes the ordinary installation's explicit guest
metadata catalogs after receiving its captured Root/kernel-overlay startup
references. A strict declaration manifest, protected native inputs and eager
object retention now provide a bounded protected declaration snapshot. This
remains an input to filesystem admission; no ownership query, access decision
or set-ID transition consumes it as authority.

## Entry points and states

| Entry point/state | Established facts |
|---|---|
| `loadAt` / `Loaded` | Strict parsed catalogs and a held lower root. Binding resolves a current physical name. The reserved `generation.manifest` name is ignored **without validating it**. |
| `snapshotAt` / `Snapshot` | One exact digest manifest/catalog set, immutable parsed declarations, and all declared objects retained together. No input authentication is claimed. |
| Production `load` / `ProtectedSnapshot` | The same snapshot plus the restricted native protection checks below. These are historical checks at capture, not a current permission grant. |
| `StartupUnavailable` | No eligible retained Root/kernel-overlay startup references. |
| `Unavailable` | Protection, manifest, catalog, object or resource failure; the native error is retained. |

Production `load` uses the captured installed-lower reference and the compiled
ordinary-install `share/darling/guest-metadata` path. Neither a guest/RPC path
nor a client vchroot can choose those inputs. Rootless, NonRoot and other
backends remain unavailable. Failure does not change ordinary server startup
and never falls back from protected loading to untrusted authority. Every
descriptor entry leaves its prior output intact on failure.

## Catalog schema and declaration generation

Catalogs retain exactly the producer's format-1 schema, including partial
coverage and `runtime_admitted=false`. UID/GID and mode are explicit. Native
ownership, paths and symlink targets supply no missing guest values. Unknown,
duplicate or missing fields, numeric coercions, invalid physical names,
nonprintable strings, unsupported versions and self-asserted admission fail.
Component grammar still matches CMake, including its case-insensitive false
constants and case-sensitive `-NOTFOUND` suffix.

`generation.manifest` has this exact byte format:

```text
darling-guest-metadata-generation 1
<64 lowercase SHA-256 hex digits> <component>.json
```

There are 1–128 records in strictly ascending filename order. Each record has
exactly one separating space and a terminating LF. Empty records, CR suffixes,
extra bytes, uppercase/nonhex digests, duplicate names, unknown versions and
invalid components fail. The manifest is bounded to 32 KiB. Every digest
covers the exact catalog bytes; the snapshot's declaration generation is
SHA-256 of the complete exact manifest bytes, using the server's existing
OpenSSL EVP dependency.

The directory must contain exactly the listed catalogs and the one reserved
manifest, with no unexpected entries. Missing, extra or mismatched catalogs
reject the complete candidate. Catalogs and the manifest must be regular
non-symlinks on their directory's mount. Reads are bounded and compare native
identity/size/mode/owner/timestamps before and after the read. This detects
ordinary concurrent modification; it is not adversarial byte immutability.
The directory's name set is checked again after object capture.

The root producer writes the manifest alongside its deterministic catalogs and
installs it for a full, unselected installation. A selected-component update
does not publish a new full manifest. Missing/stale digests make the next
protected snapshot unavailable until a matching full set is installed. Stale
unlisted component catalogs also fail; they are never silently adopted.

**A declaration generation is a content digest, not an installation epoch or
payload digest.** Reinstalling different native objects with identical
declarations produces the same declaration generation. This mechanism does
not prove payload-byte coherence across an in-place install, latest-version
freshness or anti-rollback. Administrators must finish installation before
starting a new server snapshot. No live reload is performed.

## Restricted native protection

Root launcher mode alone is insufficient: it can also classify privileged
container namespaces. Before protection, the reader independently requires
complete native UID and GID identity maps, each exactly one
`0 0 4294967295` range. It reads bounded kernel procfs inputs through a held
procfs root and the kernel's literal `self` link, with no symlink or mount
crossings below that root. Missing, mapped or malformed identity information
has no permissive fallback.

The consumer must have equal, nonzero real/effective/saved UID, equal
real/effective/saved GID, matching filesystem/effective IDs and no effective,
permitted or inheritable capabilities. The invalid all-ones ID queries check
FSUID/FSGID without changing them. These startup checks are not retained across
later credential/namespace changes.

The supported native backing is initially **ext2/3/4 only**, identified by its
kernel filesystem magic for every protected held input and ancestor. FUSE,
overlay, network and unknown backing types are refused. A user-controlled
filesystem daemon's visible UID/mode fields cannot prove host-root control.
This type restriction is necessary, not a general mount-owner attestation;
the host administrator must trust the backing filesystem and its mount setup.

Process identity mapping is separate from mount identity mapping. Each held
object is queried with `statx(STATX_MNT_ID_UNIQUE)`, then
`statmount(STATMOUNT_MNT_BASIC)` for that exact unique mount ID. The returned
mask/identity must be valid and `MOUNT_ATTR_IDMAP` absent. Missing kernel
interfaces/fields, inaccessible or detached mounts, and idmapped mounts refuse
protection. No weaker pathname or visible-owner fallback exists.

Regular inputs and traversal directories must be native-root-owned, lack group
and other write bits, and deny effective write access on the **same held
descriptor** with `faccessat2(AT_EMPTY_PATH | AT_EACCESS)`. The latter checks
actual effective access including ACL/capability effects. On the supported
POSIX ACL backing, denying group-class write also denies named-ACL write via
the ACL mask. Native UID/mode values are protection constraints only, never
the declared guest metadata.

Configured catalog directories are opened component by component from `/`;
each held parent passes protection before opening the next component. The
already-held startup lower is checked through held parents to the namespace
root. All undeclared lexical parents below the lower are checked too. There
is no pathname protection check followed by a separate path reopen. Native
ancestor walks are bounded to 256 components.

A final symlink must be native-root-owned, but its nominal write bits are not
interpreted as modifiable link contents. Likewise a final root-owned directory
node may have writable contents, as required by `private/tmp` and
`private/var/tmp`. Its protected parent controls node replacement and its root
owner controls chmod/chown. This final-node exception supplies no protection
for entries, user xattrs or timestamps. The same directory **cannot** be a
protected lower/catalog root or traversal parent; child capture through it
fails. Regular files never receive this exception.

## Held members, aliases and resource limits

Every declared physical lower name is resolved eagerly with `openat2` under
the retained lower. Intermediate/magic symlinks, escaping names and mount
crossings are refused. The final object is retained as
`O_PATH | O_NOFOLLOW | O_CLOEXEC`; its actual type must agree. A symlink's
literal target is read through that same held descriptor, compared exactly,
and never followed or normalized.

All aliases encountered in the declared set must agree on explicit guest
kind/UID/GID/mode/target, even across components. Identity comparison uses
mount/device/inode only while the native references are held. Unlisted aliases
and persistent object keys are not supplied by this check.

Snapshot binding duplicates a held member; it never re-resolves the old name
and attaches its declaration to a replacement inode. Rename, replacement and
unlink cannot redirect that reference. `DeclaredObject` keeps the declaration,
held object and declaration digest together; `protectedInput()` records only
that protected input checks passed **at capture**. Later native bytes, modes
and ownership may change. Binding does not recheck them or confer access.

Limits remain 4,096 declarations, 128 catalogs, 64 MiB of catalog bytes,
4,095 bytes per path/target and 64 physical components per declared name.
Eager snapshots retain up to 4,096 member descriptors plus the lower and
temporary construction descriptors. `EMFILE`, `ENFILE`, allocation errors,
one missing/type-mismatched object, conflicting aliases or any other error
reject the whole new snapshot. The reader does not raise descriptor limits,
drop records, publish a partial set or substitute lazy binding.

## Remaining authority boundary

No state supplies a merged-prefix-to-lower origin, existing-prefix admission,
copy-up/migration semantics, durable identity, host-owner projection, sealed
payload bytes or coherent filesystem operation authorization. A protected
declaration snapshot is not an admitted guest owner or a trust-store code
signature. Stat/getattrlist, search/access/open, creation/mutation and set-ID
paths require the same coherent source/operation contract before activation.

## Focused native controls

Run from a composed root checkout:

```sh
CMAKE=/absolute/path/to/cmake sh src/external/darlingserver/tests/run-guest-metadata.sh
```

The driver compiles the actual parser, manifest reader, protected-input helpers,
Object/FD and startup-reference sources. It builds catalogs and a manifest with
the actual root CMake producer and feeds those exact bytes to the snapshot
consumer. It uses private ordinary-user files and existing mount observations;
it creates no privileged mounts. Controls cover strict parsing, digest/name
disagreement, alias conflicts, eager replace/unlink retention, borrowed FDs,
type/link checks, unsupported protection facts and descriptor exhaustion in a
bounded child. The declaration digest equality control deliberately captures
different payload objects with the same declarations.

Set `GUEST_METADATA_SANITIZE=1` for the same implementation under ASan/UBSan.
CTest remains `darlingserver_guest_metadata`; no additional long CI cohort is
needed for these local controls. Host passing results do not qualify a guest.
The optional externally prepared protected fixture is reported separately;
without it, the driver explicitly reports that composed protected admission
was not run. The current workspace's measured UID/GID map is `1000 0 1`, so it
cannot provide a positive host-root protection result.

External controls require `GUEST_METADATA_PROTECTED_LOWER`,
`GUEST_METADATA_PROTECTED_PREFIX` and `GUEST_METADATA_PROTECTED_CATALOGS`.
An authorized setup must provide the actual installed lower and its genuinely
assembled kernel-overlay prefix in the reader's mount namespace, then run the
reader with ordinary identities and no capabilities. The fixture mirrors the
driver's three explicit producer declarations and additionally has an
undeclared root-owned `private/tmp` directory with mode 1777 and a readable
`private/tmp/file`. The latter exercises the final-directory versus traversal
parent distinction. Optional `GUEST_METADATA_REFUSED_LOWER` and
`GUEST_METADATA_REFUSED_PREFIX` supply a separately assembled exact
lower-to-overlay pair for unsupported/idmapped input refusal controls. An
overlay filesystem-type observation alone does not prove the pair's
relationship; the external setup must establish it. These variables do
not change production policy or bypass native protection. Synthetic startup
references are never positive production-admission evidence; the separate
bounded native installation-protection probe establishes the actual setup
relationship directly.

## Provenance

The schema and generation format are authored project contracts preserving the
user's explicit metadata-source decision. Public contracts consulted include
[JSON](https://www.rfc-editor.org/rfc/rfc8259),
[openat2](https://man7.org/linux/man-pages/man2/openat2.2.html),
[readlinkat](https://man7.org/linux/man-pages/man2/readlink.2.html),
[POSIX ACLs](https://man7.org/linux/man-pages/man5/acl.5.html),
[statmount](https://man7.org/linux/man-pages/man2/statmount.2.html),
[kernel ID mappings](https://docs.kernel.org/filesystems/idmappings.html),
[setfsuid](https://man7.org/linux/man-pages/man2/setfsuid.2.html) and
[access/faccessat2](https://man7.org/linux/man-pages/man2/access.2.html).
No external implementation was copied and no restricted Apple material was
used. No undocumented Darwin credential rule is introduced.
