# Published generation to read-only development authority

`PublishedGeneration::readDevelopmentAt()` reads the actual format-1 output of
the enclosing Darling tree's `tools/install/publish-image-generation.py`.
`FilesystemAuthority::seedDevelopmentGeneration()` then constructs a fresh,
read-only authority over that input's exact retained `tree` directory. This is
the first direct consumer joining the independent publisher to the existing
records, pathname, permission, and file-operation implementation.

This remains an internal development interface. Production activation returns
`EOPNOTSUPP`; no startup flag, environment selector, RPC, native privilege
change, generation selection, or legacy-prefix admission is added. The core and
reader are compiled into the server target, but ordinary startup does not call
this constructor. Successful controls do not qualify guest execution, protected
production admission, package lifecycle, migration, or power-loss recovery.

## Input and identity contract

The reader accepts a borrowed generation-directory FD and an explicit expected
publisher identifier. It owns independent read-only/O_PATH descriptors and
replaces output only after complete success. It never accepts an alternate
tree for the typed authority constructor, and exposes no source descriptor.

The publisher's ID is an independent random 128-bit value represented by 32
lowercase hexadecimal characters. Those exact **32 ASCII bytes** become the
existing 32-byte `Records::GenerationId`. The supplied nonzero 128-bit volume
ID remains separate. The exact `generation.json` SHA-256 is retained as an input
binding, not substituted for the publisher's explicit ID. The caller explicitly
chooses Export or IdentityOnly; serialized claims never choose a profile or
authorize a capture retry. Existing V1/V2 record bytes and generic APIs retain
their prior contracts.

Only the development kind, `darling-development-image-generation`, is eligible
for this reader. Its `development_untrusted` marker must be true and
`native_root_protection_observed` false. The process must have equal, nonzero
native real/effective/saved UID and GID. The reader checks actual native owners
and private backing modes. Marker strings, digests, receipts, and pathname
shapes supply no authentication. A production-kind record refuses here even
if an ordinary caller copies it or changes its actual native ownership.

The exact existing publisher schema is consumed:

| Part | Binding and validation |
| --- | --- |
| Container | Exactly `tree`, `metadata`, `input.json`, `generation.json`; held same-mount objects and private native projection |
| Generation manifest | Format/kind, explicit generation and staging IDs, root, complete entries, aliases, copied-input hashes, fixed backing policy, publication protocol, seven false qualification fields |
| Input envelope | Complete coverage, installation-complete claim, explicit root, sorted component selection, bound declaration/payload hashes, same aliases and staging ID |
| Metadata | Exact component filenames plus `generation.manifest` and `payloads.manifest`; single-link regular input files; aggregate byte budget; exact recorded hashes |
| Declarations | Existing strict catalog parser, exact union of generation entries, explicit UID/GID/mode/type, explicit physical directory ancestors |
| Payloads | Existing strict manifest parser, complete regular-file coverage, exact sizes and SHA-256 bytes |
| Physical image | Complete namespace, supported types, no mount crossings, literal symlink text, declared regular hard links and exact native link counts |

The new parser shares the existing schema-directed ASCII token and declaration
reader in `metadata-parser.hpp`. This extraction preserves the old catalog and
payload parsing rules. There is no generic JSON coercion, ignored field,
duplicate field, Unicode path normalization, native-owner inference, or missing
ancestor repair. Existing public catalog/manifest/payload parsers and OpenSSL
digest machinery are reused.

## Native observations and bounds

All lookup is descriptor-relative. The reader uses ordinary `openat` with
`O_NOFOLLOW | O_CLOEXEC`, read-only regular/directory descriptors, `O_PATH` for
literal symlinks and named-leaf comparisons, `fstat`, existing `Object`/`statx`
mount observations, `readdir`, `pread`, and `readlinkat` on retained symlinks.
`O_NONBLOCK` prevents a wrong-type FIFO from blocking a regular-file open.
Neither a raw device/inode pair nor a mount ID becomes a persistent key. Live
device/inode/mount comparisons are valid only with the corresponding held
descriptors; actual `Records::captureKey` supplies every authority object key.

The publisher's bounds remain: 4,096 entries, 128 catalogs, 64 MiB aggregate
metadata, 32 KiB declaration manifest, 64 MiB each for the envelope/generation
manifest, 4,095-byte physical paths/targets, 64 physical path components, 1 GiB
per payload and 16 GiB aggregate declared payload bytes. Alias paths count
toward the publisher's declared payload total, as in the producer. The
authority's tighter 1,024 unique-object and 4,096-edge limits are preflighted
for the whole input, including its root and explicit regular alias groups.
An oversized image never becomes a partial admitted namespace.

Complete retention consumes bounded descriptors in addition to the authority's
own retained references. Actual `EMFILE`/`ENFILE` remains a refusal; there is no
lazy incomplete snapshot fallback. Allocation errors preserve output. The
caller keeps its borrowed directory alive during capture and owns the separate
private same-mount stage and private record-store directories.

## Revalidation and native caller limitations

Revalidation checks every retained object's stable observation, current named
leaf, mount, exact directory membership, metadata/input digest, payload digest,
and literal symlink text. Atime is excluded because reads can update it. These
checks occur at initial input capture, explicit `revalidate()`, before key
capture, before and after initial record publication, and before and after
orderly close. The authority's full graph and the input's retained native keys
must agree before publication. The authority retains the input lifetime even
when the caller releases its `PublishedGeneration` wrapper.

**This is bounded observation of ordinary caller-owned development files.**
The same native caller can rewrite those files through another path or an open
writable FD. Cooperative quiescence remains required. No finite before/after
check establishes an atomic tree snapshot against concurrent arbitrary native
writers. Retained descriptors prevent identity reuse but do not seal ordinary
payload inodes.

Read-only means that this authority grants no writable data route and refuses
record/namespace mutations. It does not continuously hash every read or prevent
the native owner from changing the backing. Native changes after successful
construction can therefore affect reads before the next explicit/close
revalidation. This component must not be exposed as protected immutable
runtime authority on the strength of these observations.

## Publication failure and fresh-only lifecycle

Fresh construction uses the existing record-store publication and poisoning
rules. Every generation record starts with explicit metadata and content
revision 1. An input change before initial publication returns an error without
exposing an authority. A change detected after publication also returns an
error without exposing an authority, retaining the **active** checkpoint.
Generic development resume rejects that unfinished checkpoint. No unknown
caller-selected state is deleted to hide an ambiguous publication.

Close requires all issued pathname/open-object references to be released and
revalidates both the namespace and retained generation. Failure before clean
publication poisons the instance and leaves the active checkpoint. Failure
after clean record replacement retains that record, reports
`IndeterminateAfterRename`, and poisons the instance; it does not claim the
close was confirmed. The status changes immediately after successful record
publication, before the allocating verification, so an allocation exception
also preserves that observed publication boundary. A dedicated control injects
that failure after the actual record replacement and checks the retained clean
snapshot. This remains orderly-checkpoint behavior, not a
power-loss transaction over files and records.

There is intentionally **no typed published-generation resume**. Existing
snapshots do not persist the exact published-manifest digest. An existing
record store therefore refuses the fresh constructor, even after clean close.
The old generic `resumeDevelopment()` retains its original explicit-caller
contract; it is not safe published-generation resume or production admission.
A future typed resume must persist and verify the original complete image
binding before it can reuse a volume's records.

## Future runtime ownership

The Server should own admitted volumes and their retained generation lifetime.
Each Process needs a default retained `PathContext`, authoritative guest umask,
and managed dirfd/open-object registrations. A Thread needs an optional retained
cwd override because the current client adapters have per-thread cwd semantics.
`Process::credentialSnapshot()` already supplies coherent real/effective/saved
IDs and supplementary groups, but does not supply umask or a filesystem
admission. Credentials alone must not become authenticated admission.

An operation must select its Process/Thread context, registered descriptors and
current credentials before the volume lock; it must never wait for task
credentials while holding Process or volume locks. Fork must inherit the exact
selected context/umask/descriptor registrations at the managed fork boundary.
Successful exec preserves cwd and umask, applies managed close-on-exec, and
failed exec preserves prior state. Native descriptor numbers and unregistered
SCM_RIGHTS objects cannot substitute for a retained managed object. Data-write,
mapped-write, fileport, dup/close, and executable handoff routes must join the
same revision and privilege policy before public activation.

Current startup still mounts the legacy libexec lower with the index-disabled
recipe and creates/changes prefix objects outside this authority. A future
managed startup needs explicit protected generation selection, a complete
normal image, the measured backing arrangement, fresh upper construction with
metadata for each created object, and authenticated public adapters. This unit
does not promote that existing startup pair or a legacy prefix.

## Focused execution

Run from the enclosing root:

```sh
python3 -B tests/image-generation-authority.py
IMAGE_GENERATION_AUTHORITY_SANITIZE=1 ASAN_OPTIONS=detect_leaks=0 \
  python3 -B tests/image-generation-authority.py
```

The server runner is `sh tests/run-image-generation-authority.sh`; host dispatch
is `tests/run-host.sh image_generation_authority`; CTest registers
`darlingserver_image_generation_authority` using the actual compiled consumer.
The driver uses the existing ordinary publisher fixture and calls the actual
publisher for every positive input. No hand-authored successful generation
manifest or successful mocked native handle stands in for that join.

Controls include both actual handle profiles, explicit metadata versus native
backing, root-only mode-zero access policy, alias identity, retained lifetimes,
read-only refusal across operation routes, record publication faults, source
substitution/change across construction and close, actual descriptor exhaustion,
schema/input/payload/alias/protection failures and tighter object/byte bounds.
Historical component regressions remain separate required checks. Missing
native profiles produce explicit `BLOCKED` failure, never synthetic success.
