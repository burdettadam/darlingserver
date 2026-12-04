# EROFS authority component fixture

`host/erofs_authority_test.cpp` exercises the actual `ErofsGeneration` capture,
`FilesystemAuthority`, `PathContext` / `PathResolver`, and regular open-description
implementations. It uses the existing bounded Process / Thread fixture to call
the production Process filesystem methods. That fixture supplies task lifetime
and a real task credential mutex; it does not replace native filesystem calls,
native object identities, the permission engine, path resolution, or open-file
state.

This is a Linux component test. It does not start Darling, attach an authenticated
guest process, execute a guest binary, qualify upstream sudo, or enable runtime
admission.

## Build and ordinary refusal

Run from this repository:

```sh
sh tests/build-erofs-authority.sh /absolute/scratch/erofs-authority-consumer
timeout -s KILL 30 /absolute/scratch/erofs-authority-consumer --ordinary-refusal
```

The ordinary invocation requires actual nonzero native user and group IDs. It
passes invalid descriptors with otherwise valid selection values and requires
`EPERM` before those inputs are observed. Output, descriptors, and dumpability
must remain unchanged. This mode cannot construct a protected object and is not
a substitute for the native positive test.

## Native invocation

The parent repository's EROFS authority investigation supplies an actual
source-FD EROFS mount in its pinned Linux 7.3 VM. Its root supervisor owns the
mount and selected image lifetime. The fixed consumer arguments are:

```text
erofs-authority-consumer GENERATION_DIRECTORY GENERATION_ID MANIFEST_SHA256 IMAGE_PATH IMAGE_SHA256 MOUNTED_ROOT FINAL_UID FINAL_GID
```

The consumer opens the three protected inputs as native root with dumpability
zero. A successful capture must retain precisely one root directory capability.
Wrong image digest, manifest digest, generation ID, and a real non-EROFS input
must each refuse without replacing that capsule or changing descriptor count.
The consumer closes all borrowed inputs, permanently drops to the selected
ordinary IDs and group, clears active and ambient capabilities, sets
`no_new_privileges`, and restores dumpability zero after the ID transition.

Before running component operations it emits one bounded JSON ready record with
the observed outer PID and retained root descriptor number. The supervisor
independently observes credentials and performs the sibling access controls,
then releases the exact child through its stdin pipe. The child requires this
release within 15 seconds; its entire execution has a 60-second alarm. The final
JSON record contains the assertion count and explicit false runtime admission.

A second invocation appends `--confinement-loss` to those same arguments. It
performs the same capture, permanent drop and independent parent observation.
Only after the supervisor's sibling controls have completed and been reaped,
the consumer obtains a read grant and deliberately sets dumpability to one for
a single authority read attempt. That attempt must refuse with unchanged output
and poison the authority. Restoring dumpability to zero is only for deterministic
cleanup: subsequent reads must still return `EUCLEAN`. Destruction must retire
the root and grant descriptors. This control demonstrates authority withdrawal;
it makes no confidentiality claim for the deliberately unconfined interval.

## Behaviors exercised

The authority fixture has eleven nonroot declarations: the original nine-entry
EROFS investigation input with its existing link retargeted to a present file,
plus one absolute link and one link that ascends a directory. Its main assertions
cover these shared contracts:

- The root-owned native config is readable through a retained root after drop,
  while its declared guest owner `999:888` receives `EACCES` under guest mode
  `0000`. Guest root can read the same bytes. Guest status reports declared
  ownership and mode, including the executable's guest set-ID bits.
- Real identity-only FID keys preserve the declared hardlink pair and distinguish
  the separate equal-content executable. The existing resolver follows relative
  and absolute links, clamps root ascent, preserves literal link text, and
  rejects a final no-follow open without replacing its prior output.
- Write opens, permission changes, truncation and namespace changes refuse on
  the immutable authority. A read grant cannot become a write grant. The tests
  re-read bytes, metadata and names after these refusals.
- Idle lookups and path references retain only one root descriptor. Each regular
  open adds one data descriptor. Duplicate entries share its descriptor and
  cursor; a separate hardlink open has an independent descriptor and cursor.
  Positional reads leave the sequential cursor unchanged.
- Closing one duplicate does not retire a shared data descriptor. Closing the
  last duplicate does. Repeated close and lazy reopen returns to the same idle
  descriptor set. Authority close reports `EBUSY` with live references and
  retires its root capability after all references are released.

The Process container owns two lifetime pipe descriptors of its own. The
descriptor assertions measure those separately from backing and data
descriptors; no per-file pin is hidden in the fixture baseline.

## Provenance and scope

Expected guest metadata and payload text come from the authored repository
fixture. Expected authority, path and description behavior comes from the
existing component contracts and retained tests, not from a foreign
implementation. This fixture does not add public Apple APIs, undocumented Apple
quirks, new cryptographic implementations, or external dependencies. No
restricted source is used.
