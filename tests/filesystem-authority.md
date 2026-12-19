# Internal managed-volume records and operations

This is a **development-only component** for one caller-owned native subtree.
It retains actual native objects, records explicit guest metadata, performs a
bounded set of real file operations, and supports an explicit orderly restart.
It has no server startup registration, trusted-image admission, process/RPC
adapter, guest syscall adapter, or executable activation. The production
activation query returns `EOPNOTSUPP`. Passing these controls does not qualify a
guest, package, installation, OverlayFS mount, or privileged operation.

The component uses existing public Linux descriptor/file-handle APIs and the
public Darwin permission contracts cited below. No implementation from a
restricted source is needed. The source files are `filesystem-authority` and
`filesystem-records` under `src` and `internal-include/darlingserver`.

## Optional writable file numbers

A fresh development volume can select `ComponentVolume::writableFileNumbers`.
The same explicit choice is required on resume. Only this selection writes
`DLMREC04`. Earlier formats and read-only identities are unchanged. Seeded
objects receive one number per full key. Subsequent creates use the snapshot
sequence above the reserved seed range, so pruning does not reuse numbers.
`RecordedStatus::writableFileNumber` is local to one store history. It has no
device assignment, public stat route or role in authorization. The complete
opaque key remains the object identity.

## Identity, declarations, and retained lifetime

An identity is the entire tuple of explicit volume ID, immutable generation ID,
native opaque-handle type, and every opaque handle byte, including its length.
The live mount ID checks membership while a component is active; it is not a
persistent identity. Handle capture requests no more than both `MAX_HANDLE_SZ`
and the record limit of 256 bytes, makes one `name_to_handle_at` call with
`AT_EMPTY_PATH`, and has no alternate flag/API/identity fallback. Unsupported
native handle capture refuses construction.

Every seed path, including the empty path representing the root, requires a
complete explicit kind, UID, GID, mode, and positive content revision. The
declarations must cover every actual managed name. Native kind must match;
multiple names for one opaque key must declare identical metadata. Missing,
duplicate, conflicting, or extra declarations refuse. UID and GID are bounded
to 0 through 4294967294. An optional `chown` field means unchanged; all-ones is
never a stored identity. Native owners and native mode bits are never used as
guest ownership defaults.

The record graph stores parent key/name/target key edges. Those edges account
for names and permit restart reconciliation; they never replace object identity.
For regular files and symlinks, logical link count is the number of managed
edges. A linked directory has two plus its immediate child-directory count.
An open-unlinked object has zero managed links. Directory baselines are
established before counting child directories, because opaque-key ordering has
no relationship to tree depth. Native `st_nlink` is not an input to this
accounting.

An internal reference holds the admitted record identity and the actual native
descriptor. Copies retain the same reference. Unlink, rename replacement, and
name reuse do not retarget it. Continuing to use an admitted unlinked object
does not require another handle encoding or reopening by handle. No raw data
descriptor is exposed; all writes and truncations pass through revision
accounting. Reference destruction is not clean component shutdown.

## Complete bounded operation scope

The API takes exactly one component name relative to a retained directory
reference. It rejects slashes, empty names, `.` and `..`. Literal symlink
contents can be read, created, linked, renamed, and removed; the component does
not interpret those contents as a path. Regular open and `access` on a symlink
return `EOPNOTSUPP`.

Supported internal operations are root/lookup references, recorded status,
readlink, permission/access checks, regular-file opening, positional reads and
writes, truncate, regular/directory/literal-symlink creation, recorded
chmod/chown, hardlink, rename with replacement, unlink, and empty-directory
removal. One volume mutex serializes these operations and their record commits.
There is no atomicity claim spanning a sequence of guest path-language calls or
concurrent native writers outside this component.

An internal credential input carries real and effective UID/GID, supplementary
groups, and umask. It is not a new external credential claim. A future adapter
must obtain an authenticated process credential snapshot before taking the
volume lock. Component access checks use real IDs; opening and mutations use
effective IDs. Owner/group/other precedence, search permission, parent
write/search permission, and recorded sticky-directory checks are enforced.
Native access or operation failure is still a failure: recorded guest root
cannot grant an ordinary process native rights it does not have.

Regular/directory creation uses effective UID, the recorded parent directory's
GID, and requested ordinary permission bits masked by umask, following the
public Darwin `open` and `mkdir` pages. Native backing uses ordinary private
modes (0600 regular files, 0700 directories); changing the recorded guest mode
does not change this native backing policy. A regular creation reference retains
the requested access grant even when its new recorded mode is zero; subsequent
opens check that mode.

Data write/truncate advances a positive content revision. A nonroot writer
clears both recorded set-ID bits. Nonroot ownership changes also clear both;
the public Darwin root exception is retained. Metadata changes advance the
snapshot sequence without pretending that file data changed. The legacy write
API remains a bounded all-or-error component operation. The subsequent
[regular-file description unit](open-file-description.md) adds a distinct
counted operation that preserves reported native progress and record-publication
acknowledgement, including positive short writes. Neither API establishes full
guest write-return compatibility. An uncertain or failed mutation withdraws the
component instead of returning a fabricated rollback.

### Explicit development policies and unavailable semantics

The following are **QUIRK / unqualified component policies**, not assertions of
complete Darwin adapter behavior:

* Every special-bit creation request returns `EOPNOTSUPP`. In particular,
  inheriting a nonmember parent GID never silently grants requested set-GID
  execution authority.
* A nonroot chmod requesting set-GID while outside the object's recorded group
  returns `EOPNOTSUPP`. The retrieved public interface pages do not settle all
  target-version retention cases. Regular-file sticky mode remains root-only.
* Literal symlink creation requires exactly mode 0777 and records effective UID
  plus parent GID. Symlink chmod is unavailable. This is an explicit internal
  policy; no guest `symlink` adapter is enabled or qualified by it.
* Each component-name lookup/mutation rechecks recorded search permission from
  the supplied retained directory through the managed root. This conservative
  policy is not public `openat`, cwd, or retained-dirfd compatibility after an
  ancestor's permissions change.

The component does not implement guest path encoding/case rules, absolute or
relative symlink traversal, ACLs, file flags, xattrs, timestamps, mmap, exec,
descriptor export/adoption, process fork/dup adapters, or general mixed managed
and unmanaged namespaces. Recorded status is the named internal structure,
not a complete guest `stat` implementation. No call site routes guest behavior
through this component.

## Persistent snapshots and shutdown disposition

The store is a separate ordinary-owner 0700 directory. A separate 0700 staging
directory must share the managed native mount and be outside the managed
subtree. Data, stage, and store must be pairwise disjoint, with no ancestor
relationship. The store holds an exclusive independent directory lock. Fixed
publication names are opened relative to retained descriptors with no-follow
and exclusive-create checks. A read record file must be a private 0600 regular
file with one native link and the expected ordinary owner. Unexpected names or
pending residue refuse; there is no implicit repair or recursive cleanup.

Snapshots are bounded canonical binary records with a SHA-256 digest. This
digest detects accidental byte corruption; it is **not authentication** or a
trusted publisher. Each snapshot preserves the full key domain, root identity,
immutable read-only setting, sequence, active/clean flag, records, and edges.
Publication writes a new fixed pending file, synchronizes it, validates its
held/name identity, atomically renames it, and synchronizes the store directory.
Each successful native data or namespace mutation has its relevant native
synchronization before the corresponding record commit. Symlink creation
synchronizes its containing directories; it does not pretend to fsync an
`O_PATH` symlink descriptor.

Construction or explicit development resume publishes an **active/unclean**
snapshot before allowing operations. An active snapshot refuses restart even
when no mutation was attempted. A mutation/publication failure poisons the live
instance: status, reads, readlink, access, new lookups, opening, mutations, and
clean close all refuse with `EUCLEAN`. Ordinary permission refusals before the
mutation boundary do not poison the instance. An admitted mutation that fails
at or after that boundary is conservatively withdrawn, including a native
error whose exact side effects cannot be acknowledged here.

Explicit close requires all issued references to have been released. It removes
zero-link records from the candidate checkpoint and rescans every surviving
native managed name, full key, and kind before publishing a clean checkpoint.
It does not hash or authenticate file contents. The returned `CloseStatus`
distinguishes outstanding references, failure before clean rename,
indeterminate acknowledgement after clean rename, and confirmed success.

A failed final fsync after clean-record rename can leave a coherent visible
clean checkpoint. The live instance remains poisoned and cannot report
confirmed close. A later **explicit development resume** may accept that
observed clean checkpoint only after complete namespace/key/kind/record
revalidation. This acceptance does not prove the previous close returned
success or that an unacknowledged write survived a power loss. A failed close
before rename leaves active or partial publication state and refuses resume.
There is no best-effort poison marker masquerading as proof of durable failure
recognition, no automatic startup recovery, and no crash/power-loss
qualification.

All out-of-band native mutation is outside the component contract. An observed
name/key mismatch withdraws authority, but this is not a claim to detect every
in-place external data write, ACL change, or hostile publisher. The ordinary
owner can alter its own backing and records. Trusted-generation admission,
immutable publisher protection, native backing capability, and complete guest
adapters remain mandatory before any production activation could exist.

Fixed component bounds are 16,385 objects, 16,384 edges, 32 MiB encoded records,
256 opaque-handle bytes, 64 directory levels, 255 bytes per component name,
4096 bytes for scanned relative paths and literal symlink targets, 256
supplementary groups, and 1 MiB per data read/write. These are internal bounds,
not guest platform limits.

The 4096-byte relative-path bound is a shared graph invariant, including every
hardlink alias and every descendant of a moved directory. Record validation,
encoding, decoding and native admission scans enforce the same limit. Create
checks the existing parent's path plus the prospective name before creating a
staged native object; its later complete graph check still uses the actual new
opaque key. Link and rename validate the candidate graph before their native
namespace operations. Directory-depth admission is likewise checked before
creation. Refused path/depth growth leaves the active component, native
namespace, staging directory and persisted records unchanged.

## Controls and evidence boundaries

Run the standalone `tests/run-filesystem-authority.sh`. It builds the actual
source with warnings as errors, OpenSSL and pthreads, and uses only temporary
ordinary-user files. The runner requires real native opaque handles for the
three supported object kinds; missing support prints `BLOCKED` and exits 2.
There is no mounted/backend identity fallback or success on an unavailable
native prerequisite. The test processes have bounded alarms. Fixtures and
builds are confined to the runner-owned temporary directory.

The aggregate host-harness entry is `tests/run-host.sh filesystem_authority`;
it delegates to that same standalone runner. Actual CMake builds register four
separate tests: `darlingserver_filesystem_records`,
`darlingserver_filesystem_account`, `darlingserver_filesystem_authority`, and
`darlingserver_filesystem_path_bound`. They compile the actual implementation,
use the existing private-directory wrapper where needed, link existing
libcrypto/pthread dependencies, and fail on `FAIL` or `BLOCKED`. Each CTest has
a 60-second timeout. No production executable/startup registration is added.

The four registered CTests were built and run once against the approved source
and all passed, retaining the 204 constituent controls. The aggregate runner's
ordinary and ASan/UBSan evidence remains separately source-bound; registration
verification did not rerun unrelated tests or broaden package/guest claims.

The controls cover explicit declaration coverage and alias conflicts; complete
key fields; no-follow store publication; digest/canonical-format failures;
record IDs and counts; actual access, creation, data, link, rename, sticky and
retained-unlinked behavior; immutable generation/read-only policy; private
staging; every injected record publication boundary; poisoned read refusal;
shutdown acknowledgement ambiguity; graph mismatch; serialization; and restart
through a fresh executable with no old component descriptors or memory.

Failure injection is an explicit per-instance interface, never a process-global
syscall replacement. Native operations still run. A pre-seed hidden symlink
hardlink creates real native nlink 2 versus one managed edge; this distinguishes
logical accounting without fabricating opaque identity or altering a live
component behind its back. Codec-only and ordering controls use labeled
synthetic key bytes; they make no native filesystem claims.

The directory-order control includes the actual source body. It also
discriminates an archived **unpublished draft** whose single-pass accounting
lost child counts when opaque-key order reversed tree depth. That archive is
not a published Git baseline. Its source hash and the before/after receipts
belong with the review evidence. Later sanitizer reports must distinguish
AddressSanitizer/UBSan from LeakSanitizer if tracing makes leak scans unavailable.

The accumulated-path control runs the actual component against long native
directory chains, using one component per native call. It covers the exact
4096-byte limit, refusals at 4097 bytes, hardlinks, a subtree move whose own
destination path fits but whose descendants do not, unchanged native/staging
and record state, usable retained references, and successful close/resume after
refusal. It also checks record encoder/decoder rejection of an overlong graph
with a valid integrity digest. The same control is replayed against the exact
archived eleven-file unpublished candidate from independent review, preserving
its original 174-control evidence. That earlier evidence did not cover the
accumulated-path invariant.

The separate corrected hosted managed-volume discriminator still has its two
required symlink-nlink metadata failures. Nothing in this component edits or
waives those requirements, converts logical accounting into native-metadata
qualification, or claims the local fixture exercised OverlayFS copy-up/remount.

## Public interface sources

* [Linux opaque file handles](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html):
  full opaque handle fields, `AT_EMPTY_PATH`, ABI request bound, mount-ID scope,
  and stale/unlinked limitations. No open-by-handle permission is used.
* [Linux rename](https://man7.org/linux/man-pages/man2/rename.2.html):
  open-reference lifetime, replacement, same-inode no-op, and no-replace rename.
* [Linux fsync](https://man7.org/linux/man-pages/man2/fsync.2.html):
  separate file and directory synchronization and possible errors.
* [Public Darwin access](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/access.2.html):
  real-ID access, search, class precedence, and privileged `X_OK` note.
* [Public Darwin open](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/open.2.html)
  and [mkdir](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/mkdir.2.html):
  parent-directory group inheritance and creation mode/umask.
* [Public Darwin chmod](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/chmod.2.html)
  and [chown](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/chown.2.html):
  ownership permission, sticky behavior, set-ID clearing and root exceptions.
* [Public Darwin symlink](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/symlink.2.html):
  literal target contents and parent permission requirements. This page is not
  used to invent unspecified target-version symlink mode behavior.
