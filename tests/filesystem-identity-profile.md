# Explicit native handle profiles in development filesystem authority

## Result and scope

This component binds native opaque identities and persisted records to an explicit
native request profile. Its default remains the existing Export request. A caller
may explicitly request IdentityOnly, and a clean store can resume only under the
profile it declares. The selected profile is never inferred from handle bytes,
the filesystem, a mount option, a failed request, or the stored format.

The implementation remains internal development code. All constructors retain
their `seedDevelopment`/`resumeDevelopment` names, and
`productionActivationStatus()` still returns `-EOPNOTSUPP`. This change supplies
no startup route, authenticated process adapter, guest syscall adapter, descriptor
adoption, mount recipe, trusted installation admission, or production capability.

The frozen candidate passed 104/104 dedicated controls in the ordinary build and
104/104 under ASan/UBSan with leak scanning disabled. The unchanged authority
controls passed 204/204; the unchanged pathname controls passed 157/157. The actual
registered CMake target and its one CTest passed, executing all 104 profile
controls. These are host component results on ordinary caller-owned native files.
They do not qualify a Darling guest, complete server, package, or mounted backend.

The machine-readable source/run receipt is
[`filesystem-identity-profile-results.json`](filesystem-identity-profile-results.json).
Baseline server revision:
`d1862bba016dc796f13343f98f78fb45390ae612`.

## Public contract and design provenance

The native request contract comes from the public Linux
[`name_to_handle_at(2)` manual](https://man7.org/linux/man-pages/man2/name_to_handle_at.2.html)
and installed public Linux/glibc declarations in `fcntl.h`. The manual describes
opaque handle type/bytes, an empty-path request against a retained descriptor,
the identity-only `AT_HANDLE_FID` flag, and failures for unsupported requests,
filesystems or insufficient handle capacity. Identity-only handles do not promise
that `open_by_handle_at` can reopen an object. This component never calls that
reopening API.

The explicit configuration and format policy below are project architecture
choices, approved for this fork. They are not an undocumented Darwin behavior or
a claim that a native handle profile establishes trust. The prior approved root
experiment is recorded separately in
`tools/upstream-sudo/NATIVE-PUBLICATION-AND-FID-RESULTS-2026-12-03.md` and its
`local-evidence/native-generation-fid-2026-12-03/` receipt. That hosted indexed-FID
experiment passed its 27 requirements under the existing verifier. This server
unit neither reruns that experiment nor changes its verifier or mount recipe.

The dedicated local controls ran on Linux 6.18.64, x86_64, with GCC 14.2.0 and
ordinary equal real/effective UID/GID 1000. The public request bits resolve to
`AT_EMPTY_PATH = 4096` and `AT_HANDLE_FID = 512`; public handle capacity is 128
bytes. Actual local captures returned type 1 and 12 bytes in both profiles.
Those are observations of this local filesystem. The separate hosted overlay
results returned a different opaque representation; neither type nor length is
used to choose a profile or to replace complete key comparison.

No restricted Apple material, disassembly, application-specific behavior,
third-party implementation copy, native elevation, or new dependency informed
this change. The implementation uses the existing OpenSSL digest dependency.

## Profile and key contract

`Records::NativeHandleProfile` is a closed `uint8_t` enum:

| Profile | Value | One native request | Wire format |
|---|---:|---|---|
| `Export` | 1 | `AT_EMPTY_PATH` | Existing `DLMREC01` |
| `IdentityOnly` | 2 | `AT_EMPTY_PATH | AT_HANDLE_FID` | `DLMREC02`, explicit profile byte 2 |

Unknown enum values are rejected. Profile fields are appended with an Export
default to `Key`, `Snapshot`, and `ComponentVolume`, preserving the existing
aggregate initializers' meaning. These are internal C++ types; their changed
layout requires consumers to be rebuilt and is not a public binary ABI promise.

The existing `captureKey(fd, volume, generation, output, mountId)` overload stays
available and delegates to Export. The new overload adds the explicit profile
before the output arguments. It validates the request before a native call and
publishes the output key and live mount ID only after success. It uses the
existing bounded buffer, `min(MAX_HANDLE_SZ, maxHandleBytes)`, in a single
`name_to_handle_at` call. Native errors propagate without a capacity retry or a
different profile request. If the build headers do not declare `AT_HANDLE_FID`,
the IdentityOnly branch returns `-EOPNOTSUPP` before a native call. That branch is
a reviewed source policy; this receipt contains no build or runtime execution
with the macro absent and makes no support claim for such an environment.

Key equality and ordering include the profile in addition to the complete
volume, generation, opaque type and opaque bytes. Two otherwise identical keys
under different profiles are distinct. The live mount ID remains a live
admission check, not a persistent substitute for identity. Native ownership,
inode numbers, diagnostic paths and handle lengths do not select or replace a
key.

## Record format and exact legacy compatibility

Export encodes the unchanged `DLMREC01` bytes. Decoding V1 assigns Export to the
snapshot and every decoded key. V1 is not treated as a store whose profile may
be chosen later.

IdentityOnly uses `DLMREC02`. Immediately after the existing sequence, clean and
read-only fields, it adds one required byte with value 2. The remaining key,
metadata, edge and digest encodings are unchanged. The single declared profile
binds all keys in that snapshot. V2 carrying Export, an unknown profile, an
unknown version or noncanonical extra bytes is rejected. Its digest covers the
profile byte. Graph validation also rejects a mixed profile in the root,
records, edge parent or edge target before encoding.

A small fixture was independently compiled against the exact published d1862
record and utility sources to produce a legacy golden record. The result is
449 bytes with SHA256:

`54cd490dc76cf64458070776710cf40d5f74d758b1f603ba306cab2141ae9a1b`

The dedicated current control embeds those exact bytes and checks current
default encoding, historical decoding and byte-identical re-encoding. This
comparison uses an exact old output, not only a round trip through the new
codec. Synthetic codec keys are confined to codec tests and do not stand in for
successful native captures.

The first attempt to compile that small baseline fixture failed because its
unbraced same-line loop triggered `-Werror=misleading-indentation`. The original
fixture and error are preserved. Only fixture formatting changed; the copied
baseline production sources remained exact. The corrected baseline fixture
compiled and ran successfully. That first failure is a fixture compilation
failure, not reproduced product behavior. The profile API is new; this report
does not describe its absence in d1862 as a runtime regression.

`Store` remains a generic serializer and ordinary private-file publisher. Its
digest is integrity bookkeeping, not authentication. A caller able to author
and replace the entire untrusted store can deliberately produce a different
valid snapshot. Cross-profile reuse refusal here is an **authority admission and
resume constraint**; it is not a claim that raw `Store::publish` authorizes one
profile or protects metadata from its ordinary native owner.

## Authority propagation and refusal order

Every authority capture uses `ComponentVolume.handleProfile`: initial root and
staging captures, retained-node captures during scanning/lookup/current-parent
selection, regular data-open verification, and staged-object named verification
before creation is published. There is no separate default call left in an
authority path.

Development resume first checks the ordinary directory prerequisites, locks and
reads the store, rejects an unclean checkpoint, then compares stored and requested
profiles. A mismatch returns `-ESTALE` before any handle capture. It does not
change the requested profile, recapture under the stored profile, write a new
format, or repair the store. An occupied active output still returns `-EBUSY`;
an unknown profile cannot reach a native capture. On a matching clean request,
the existing native graph/domain validation and active-session publication still
run.

The two mismatch controls cover both Export store / IdentityOnly request and
IdentityOnly store / Export request. They assert zero observed and zero forwarded
native calls, exact unchanged store bytes, no pending publication file, and an
unchanged previously closed output with confirmed close status. Each then
resumes under the correct explicitly supplied profile, opens actual data and
closes cleanly. A separate fresh executable resumes each profile with no
inherited authority state or component descriptors.

## Control construction and results

The control links the actual records, authority, path context, resolver and
utility translation units. Its source includes both the existing native Object
header and pathname resolver header, with compile-time type checks to keep the
existing `FinalSymlink` and new `PathFinalSymlink` namespaces distinct.

The sole native wrapper is the test linker's GNU
`--wrap=name_to_handle_at`. Successful paths always forward to the actual
implementation; the fixture never manufactures successful handles. The wrapper
tracks calls, forwarded calls, native successes, native failures, injected
failures, request flags and buffer capacity separately. An actual bad-descriptor
request exercises a forwarded native failure. EINVAL, EOPNOTSUPP and EOVERFLOW
are separately injected as one-call negative controls; each is followed by a
real successful capture after the seam disarms. `component_success` in the raw
observation lines is the success of the named outer operation, not a count of
native captures.

| Control group | Result | Boundary established |
|---|---:|---|
| Dedicated profile driver, ordinary | 104/104 | Exact V1 bytes, V2/domain validation, actual captures, fixed requests, native and injected failures, both mismatch directions, actual data operations, close and fresh-exec resume |
| Dedicated profile driver, ASan/UBSan | 104/104 | Same control coverage; leak scanning disabled |
| Existing records/account/authority/path-bound suite | 204/204 | Unchanged 47 records, 2 accounting, 124 authority, 1 fresh-exec, 30 path-bound controls |
| Existing pathname suite | 157/157 | Unchanged 50 context and 107 resolver controls |
| Actual CMake/CTest profile registration | 1/1 | All 104 controls run through the registered target |

The first profile candidate passed 102/102. Two additional controls then made
forwarded native EBADF failures explicit, and the observation field was renamed
from `accepted` to `component_success` to avoid mixing phase success with capture
counts. The exact initial source and its log are preserved. No failing product
control was removed or weakened. Final source hashes were stable across each
recorded final run.

The standalone dispatcher is:

```sh
sh tests/run-host.sh filesystem_identity_profile
FILESYSTEM_IDENTITY_PROFILE_SANITIZE=1 ASAN_OPTIONS=detect_leaks=0 \
  sh tests/run-host.sh filesystem_identity_profile
```

The only new registered target is `dserver_filesystem_identity_profile_test`,
and its only CTest name is `darlingserver_filesystem_identity_profile`. The test
uses a fresh private directory and a 60-second bound. An unavailable native
prerequisite is a failing `BLOCKED` result; it does not select a weaker identity
mechanism. No broad CI or full server build was run.

## Remaining boundaries

This profile does not prove a mount configuration, exported-handle reopening,
cross-mount or reboot stability, trusted volume/generation identifiers, hostile
native-writer exclusion, crash recovery, complete pathname compatibility,
installation protection, authenticated credential adapters or production
activation. The previously documented authority and path limits remain in
force. In particular the generic record store is still owner-writable,
component operations use their existing serialized development contract, and
production admission and all guest/native adapters must be joined separately.

No held native StackPool, libkqueue or Process-event work is part of this unit.
The prior lifecycle, saved-ID, native publication, and indexed-FID evidence is
unchanged. The evidence directory holds commands, raw logs, baseline sources,
initial and final candidates, public-ABI source hashes and a byte/SHA256 index;
it contains no executable or build directory.
