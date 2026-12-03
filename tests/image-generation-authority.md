# Published generation to read-only development authority

`PublishedGeneration::readDevelopmentAt()` reads the actual format-1 output of
the enclosing Darling tree's `tools/install/publish-image-generation.py`.
`FilesystemAuthority::seedDevelopmentGeneration()` then constructs a fresh,
read-only authority over that input's exact retained `tree` directory.
`resumeDevelopmentGeneration()` can reopen its later clean bound checkpoint.
This is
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
authorize a capture retry. Existing unbound V1/V2 record bytes retain their
prior contracts. New typed sessions use a distinct V3 record with the original
manifest digest persisted alongside the explicit native profile.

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

The publisher and declaration reader permit 16,384 nonroot entries, 128
catalogs, 64 MiB aggregate metadata, a 32 KiB declaration manifest, 64 MiB each
for the envelope/generation manifest, 4,095-byte physical paths/targets,
64 physical path components, 1 GiB per payload and 16 GiB aggregate declared
payload bytes. Alias paths count toward the declared payload total. Records
permit 16,385 unique objects (including the root), 16,384 edges and 32 MiB of
encoded bytes. The whole input is preflighted, including explicit alias groups;
an oversized input never becomes a partial namespace. The generation-store
name limit remains 4,096 and is independent of image entry capacity.

### Shared read-only image retention

Each retained generation object is held by `shared_ptr<const Object>`. The
private typed constructor passes the exact pins together with the keys captured
from them. Resume still checks the persisted identity profile and manifest
before any native key capture. The authority maps complete keys to these pins;
its ordinary namespace scan must match both the key and the live native object
(device/inode/type while both descriptors are held). Missing or different pins
refuse. Authority Nodes retain those same objects rather than owning another
long-lived native descriptor for every image member. The complete retained
input and its revalidation callback remain alive through orderly close.

This sharing applies only to typed read-only generation construction/resume.
Mutable development components keep their independent owned descriptors, and
open data grants still obtain their own access-checked descriptors. Directory
enumeration and all regular reads use independent enumeration handles or
positional reads, so sharing an image pin does not introduce a shared native
file offset. No public descriptor or writable image descriptor is exported.

The real 607-entry control limits its child process to 47 free descriptor
numbers after loading the image. The preceding implementation fails that join;
the shared-pin implementation seeds, reads after image-wrapper release, closes,
resumes and retires all descriptors under the same limit. A separate actual
publisher fixture covers 12,288 entries. Deliberate complete exhaustion refuses
before checkpoint publication, preserves outputs and releases temporary
references. The tests restore the child's original limit after each scope.

Actual `EMFILE`/`ENFILE` remains a refusal; the numeric entry bound is not a
promise that every host can retain that many descriptors. No resource limit
is raised by product code, and no partial/lazy capture fallback is introduced.
Allocation errors preserve output. The caller keeps its borrowed directory
alive during capture and owns the separate private same-mount stage and
private record-store directories.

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

## Bound checkpoints and typed resume

V3 is exclusively a read-only development published-generation record. Its
header retains the existing sequence, clean flag and read-only flag, followed
by the explicit one-byte native profile and all 32 manifest-digest bytes. The
existing volume, generation, root, complete graph and final record checksum
follow. The checksum covers the binding too. A bound record requires a nonzero
digest, canonical 32-byte lowercase hexadecimal generation identifier, content
revision 1 for every record, and no unreachable objects. Unbound Export still
encodes as V1, and unbound IdentityOnly still encodes as V2; both exact older
encodings are pinned by independently compiled predecessor fixtures.

Typed resume accepts only an actual retained development `PublishedGeneration`
and a clean V3 checkpoint. Before any native handle request, it verifies the
persisted profile, volume, generation, read-only policy, exact manifest digest
and sequence capacity. It then compares the entire actual native-key graph,
every path and alias, and all explicit metadata including content revision.
Revalidation runs before and after active-record publication. Only complete
success replaces the output authority and retains the new input lifetime.

Prepublication refusals leave the record bytes unchanged. Unbound old records
cannot be promoted by matching filenames or metadata; they return `ESTALE`.
Generic `resumeDevelopment()` rejects a clean bound record with `EOPNOTSUPP`.
An interrupted active checkpoint still returns `EUCLEAN`. These distinctions
prevent accidental use of the wrong internal constructor; the ordinary native
owner can still rewrite its own records, so neither the format nor its digest
is an authentication or tamper-resistance boundary.

The fresh constructor still refuses every existing store, including a clean
bound checkpoint. It never silently selects resume. A caller must explicitly
choose the typed resume route and supply the same complete retained image.
Separate-process controls create and close a real published generation in one
process and reopen it in another for both native profiles. A valid manifest
whose whitespace alone changed is still rejected against the old checkpoint.

## Publication failure and lifecycle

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

Resume uses the same publication boundary. A failure before replacement retains
the older clean record and any observed pending-publication residue, which is
not repaired implicitly. A failure after replacement retains the new active
bound record and exposes no authority. This includes allocation failure in the
post-publication image check. A subsequent attempt cannot treat the unfinished
session as a clean checkpoint. No new crash or power-loss recovery guarantee
is added.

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
schema/input/payload/alias/protection failures and finite namespace/object/byte bounds.
Historical component regressions remain separate required checks. Missing
native profiles produce explicit `BLOCKED` failure, never synthetic success.
