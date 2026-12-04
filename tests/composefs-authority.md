# Composefs authority component fixture

`host/composefs_authority_test.cpp` exercises the actual distinct Composefs
capture and the shared authority, path and regular open-description code.
`host/immutable_authority_test_support.hpp` supplies the existing bounded
Process/Thread lifetime seam and the same behavioral controls used by the EROFS
consumer. Native filesystem operations, permission evaluation, FIDs and the
task-credential mutex remain real. No native call is replaced by a successful
model result.

This is Linux component evidence. It does not start Darling, attach a guest
syscall channel, implement a production generation selector, qualify guest sudo,
or activate a new backing.

## Build and ordinary refusal

```sh
sh tests/build-composefs-authority.sh /absolute/scratch/composefs-authority-consumer
timeout -s KILL 30 /absolute/scratch/composefs-authority-consumer --ordinary-refusal
```

The CMake target is `dserver_composefs_authority_test`; its ordinary CTest is
`darlingserver_composefs_authority_refusal`. This mode requires actual nonzero
native user/group IDs and checks that capture refuses before observing invalid
borrowed descriptors, without changing output, descriptor count or dumpability.
It does not supply native capture success. `build-immutable-authority.sh` is the
shared compiler recipe for the EROFS and Composefs wrappers.
The Composefs wrapper also requires the selected public statmount and fs-verity
UAPI declarations at build time. This makes an old runner header set fail
explicitly before compiling a consumer for a newer VM kernel.

## Native interface

The root repository's isolated Linux 7.3 VM supplies actual source-FD composed
mounts and protects their source images, policy directories and pathname
ancestry. It owns their attached lifetime and orderly retirement. The consumer
arguments are:

```text
composefs-authority-consumer A_GENERATION_DIRECTORY A_GENERATION_ID A_MANIFEST_SHA256 A_IMAGE_PATH A_IMAGE_VERITY_SHA256 A_MOUNTED_ROOT B_GENERATION_DIRECTORY B_GENERATION_ID B_MANIFEST_SHA256 B_IMAGE_PATH B_IMAGE_VERITY_SHA256 B_MOUNTED_ROOT FINAL_UID FINAL_GID [--policy-only C_GENERATION_DIRECTORY C_MANIFEST_SHA256] [--confinement-loss]
```

The image inputs are expected fs-verity digests, not raw-file SHA-256 hashes.
A and B deliberately reuse the same explicit publisher identifier and logical
volume, while their image and policy digests differ. This prevents a test from
passing merely because two arbitrary generation names differ.

The optional C selection uses A's exact image, mounted root, publisher identifier
and volume with a separately selected manifest. Its files and links match A;
only the declared owner of `private/config` changes from `999:888` to
`1000:889`. Native FID bytes are therefore the same while the complete guest
object key must differ. The parent creates and records these test-only policy
selections explicitly; they are not production publication or admission tokens.

The shared authored paths include `bin/task`, its actual hardlink
`bin/task-alias`, the independent equal-byte `bin/task-independent`, mode-zero
`private/config`, and relative, absolute and ascending links. A's config owner
is `999:888`; B's is `1000:889`. The executable's declared guest metadata remains
`124:457/06755`. Capture's exact manifest/payload check binds any additional
fixture entries, including A's unique `data/a-only` payload, which is absent
from B. The consumer reports the resulting entry counts rather than
assuming a fixed total.

## Observation and behaviors

Capture runs in a single-threaded nondumpable native-root actor. Wrong selected
image digest, manifest digest, publisher identifier or non-OverlayFS root must
refuse while preserving the previous capsule and descriptors. Each successful
capture closes its three borrowed inputs and retains one root descriptor.

After the selected permanent ordinary-ID drop, both capsules join the existing
authority. The optional same-image policy comparison joins and retires before
readiness. The ready JSON contains `root_fd` for A, `root_fds` for A and B, and
`retained_descriptors: 2`. The supervisor must independently observe the exact
ordinary credentials, confinement and descriptor set and finish the sibling
access attempts before releasing the actor with `G`. The wait is bounded to
15 seconds and the entire consumer to 60 seconds.

The ordinary native actor can read each projected config using the retained
root capability, while guest mode-zero owner access is denied. The common
authority controls verify explicit guest stat metadata, hardlink identity,
distinct equal-byte objects, literal and resolved symlinks, read-only refusals,
shared/independent open-description offsets and descriptor retirement.

Cross-generation controls compare complete keys and refuse foreign object,
data and retained-path references without replacing outputs or poisoning either
valid authority. The receipt separately reports whether A and B actually reused
the same native FID. The optional same-image policy case necessarily supplies a
same-FID control and refuses adopting the old selected path.

For old-description lifetime, a bounded Process opens A's unique payload and
records its selected key, metadata and initial bytes. The caller retires its
external A owner and selects B for new pathname operations, and the old Process
still reads the same bytes and metadata through A's existing description even
though B has no corresponding pathname. Detachment with that live handle
continues to return `EBUSY`. Closing the last handle and detaching retires A's
root while B remains usable. This tests existing ownership across a local
selection change; it does not add a selector or permit replacing a live Process
attachment.

`--confinement-loss` uses the same independent ready handshake, then deliberately
makes the actor dumpable for one retained read. The read must refuse before
output and permanently poison the affected authority. Restoring dumpability is
for cleanup only; it cannot reactivate the authority. The fixture makes no
confidentiality claim during this deliberate invalid interval.

As with the EROFS investigation, capture precedes effective/filesystem ID
changes. The later observation does not qualify uninterrupted confinement
through that transition. The production startup owner and authenticated guest
route remain separate work.

## Path-based native capture/drop component

The same executable has a separate one-generation mode:

```text
composefs-authority-consumer --native-transition GENERATION_DIRECTORY GENERATION_ID MANIFEST_SHA256 IMAGE_PATH IMAGE_VERITY_SHA256 MOUNTED_ROOT FINAL_UID FINAL_GID [--wrong-image-digest]
```

It calls the actual dormant `ComposefsGeneration::captureAndDrop` factory. The
outer fixture still owns upstream source-FD mounting, the protected repository
and private attached view, and their complete lifetime. The factory does not
mount, unmount, collect, select a production image or install a guest route.

The directory-backed and Composefs factories share one fixed private native
adapter and the existing terminal transition orchestration. Every effective and
filesystem ID change occurs before a source is opened. The prepared process has
the selected ordinary effective/filesystem IDs, exactly the existing capture
capabilities, `no_new_privs=1`, zero dumpability, one thread and its original
namespace witnesses. Only then does the Composefs adapter open the three
canonical native paths. It verifies their root-owned ext-family parents
separately from the mounted OverlayFS root, captures the existing image/policy/
FID binding, rechecks the native names and retires all temporary references.

The private prepared capture uses the namespace witnesses observed as root;
it never reopens PID 1's namespace under the prepared ordinary effective UID.
The public borrowed-FD investigation factory keeps its existing root-only
admission. No intermediate permit, source descriptor or caller-supplied
callback is exposed. Any failure after the first native mutation attempt
retires the candidate and terminates. Final real/saved UID changes leave the
already selected effective/filesystem IDs unchanged; there is no
`PR_SET_DUMPABLE` after capture.

The new consumer inherits only its protocol streams and starts with SIGUSR1
blocked. Successful return must preserve that mask and establish the exact
ordinary IDs/groups, empty capabilities, securebits zero, `no_new_privs=1` and
non-dumpability. It verifies the selected identity/digests and joins the same
shared authority. Its readiness JSON has `native_transition: true`,
`root_fds: [root_fd]` and `retained_descriptors: 1`. The parent independently
observes credentials, root ownership and same-UID sibling denials before
releasing it. The consumer then exercises the shared guest policy, path and
description controls, retires the authority and checks complete descriptor
retirement. The final observation includes `native_transition_completed: true`
and `signal_mask_restored: true`; `runtime_admitted` and `production_startup`
remain false.

`--wrong-image-digest` changes only the expected image digest before calling the
same factory. The actor must terminate with `EX_OSERR` before emitting readiness;
a returned refusal, skipped check or accepted image fails this control.

The ordinary-refusal mode also exercises the new factory with nonexistent
canonical paths and confirms that refused preflight preserves IDs, signal mask,
dumpability, `no_new_privs`, descriptors and empty output. Invalid canonical
paths and unordered final-group policy refuse before native mutation. These
ordinary checks and the existing transition model do not supply native-root
success. Native results are recorded by the enclosing source-bound VM harness.

## Provenance

Behavior comes from the existing shared authority/path/description contracts
and explicit repository fixtures. The cross-generation case follows the actual
Composefs investigation's repeated native FIDs and mount IDs. No Apple binary,
restricted source, application-specific behavior or new cryptographic algorithm
is used by this fixture. The path-based transaction uses the same public Linux
contracts listed in [the native transition documentation](native-generation-transition.md).
