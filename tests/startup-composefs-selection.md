# Protected Composefs installation selection

The internal `StartupComposefsRequest::installedSelection` entry point reads
the required `selection.json` beneath a configured fixed installation. It uses
the coordinator's existing descriptor walk, native-root environment checks,
protected ancestry, static helper rules, helper retirement and capture/drop
transaction. It does not obtain a path from a guest, environment variable or
request argument, and it does not enable guest filesystem or exec authority.
The application chooses the fixed configured root before calling this internal
entry point; a nonempty configuration requires successful selection.

## Installer record

The complete format-1 schema has these fields and no others:

| Field | Required value |
| --- | --- |
| `format` | Integer `1` |
| `kind` | `darling-composefs-startup-selection` |
| `generation_id` | 32 lowercase hexadecimal characters, the published policy generation |
| `manifest_sha256` | Nonzero 32-byte digest, written as 64 lowercase hexadecimal characters |
| `image_fsverity_sha256` | Nonzero 32-byte fs-verity image digest, written as 64 lowercase hexadecimal characters |
| `volume_id` | Nonzero 16-byte volume identity, written as 32 lowercase hexadecimal characters |
| `helper_sha256` | Nonzero 32-byte SHA-256 of the static installed helper, written as 64 lowercase hexadecimal characters |
| `launcher_uid` | Authorized native UID, integer in `1..4294967294` |
| `launcher_gid` | Authorized native primary GID, integer in `1..4294967294` |
| `guest_activation` | Boolean `false` |

The reader reuses the shared schema-directed ASCII JSON parser. Duplicate,
unknown, absent or coerced fields refuse. JSON whitespace is accepted within
the 4096-byte total limit; a final newline is optional. The selection file is
single-linked, regular, root-owned and group root, with no execution, special,
group-write or other-write bits. The installation root remains private. Every
held input and lexical ancestor must satisfy the existing supported unmapped
ext-family backing contract. Missing selection, invalid metadata, unsupported
backing and malformed records are errors, never requests for legacy fallback.

The on-disk UID/GID are authorization constraints. They must equal the current
launcher's independently captured native UID/GID. The actual IDs and complete,
sorted, unique supplementary group set passed to capture come from that runtime
identity; disk data cannot choose credentials to enter. This initial format
therefore selects one native user's instance deliberately.

The selector pins the exact static helper's bytes with SHA-256 while retaining
the descriptor, and checks the binding again immediately before helper exec.
It retains the selector in the same protected node graph as the helper, policy,
repository, image and mount target. Name replacement or in-place metadata
changes refuse on revalidation. All protected request descriptors retire before
the existing capture transaction changes effective/filesystem IDs. Policy and
fs-verity validation remain in that shared transaction.

## Focused local controls

```sh
sh tests/run-startup-composefs-selection.sh
sh tests/run-startup-composefs-coordinator.sh
```

The selection suite executes the real format parser, native environment refusal,
runtime identity/group validation and held-descriptor SHA-256 checks. It checks
unsupported versions, development kind, invalid digests/volume, zero/sentinel/
overflow/signed/coerced IDs, unknown/duplicate/missing fields, incomplete or
trailing bytes, bounds and unchanged output on refusal. The hash check uses
the standard SHA-256 `abc` vector and a changed same-size native file. The
existing coordinator suite continues to exercise fixed helper processes and
readiness ownership. Both local suites have an explicitly refusing capture
stub; neither can manufacture protected authority or qualify guest startup.

The native Composefs profile exercises real protected selection, its refusal
controls and the coordinator lifecycle. A full linked Darling build,
Server/launchd startup, authenticated guest routing and unchanged sudo remain
distinct qualification gates.

## Provenance

This uses the existing Darling metadata parser, coordinator and public Linux
descriptor, `openat2`, process credential and namespace contracts, plus OpenSSL
EVP SHA-256. It introduces no Apple API behavior, uses no restricted Apple
material and does not add cryptographic primitives or new dependencies.
