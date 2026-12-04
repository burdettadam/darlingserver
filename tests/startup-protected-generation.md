# Protected generation startup ownership

`StartupProtectedGeneration` owns a prepared `ProtectedGeneration` independently
of `StartupDirectories`, the legacy `SYSTEM_ROOT` lower, and filesystem authority.
The actual startup still prepares an empty slot. There is no new selector,
environment variable, CLI option, mounted lower claim, or runtime activation.

A separate dormant `captureAndDrop` factory now owns native preparation,
capture and final drop in one fail-closed transaction. It completes all
effective/filesystem ID changes before source open, confines the empty process,
then captures under a narrow capability set and commits only real/saved UID
changes. See [native transition contract](native-generation-transition.md) for
the exact ordering, trusted-caller requirements, terminal failure behavior and
local test limits. The `prepare` helper described below still provides only
current-state handoff checks when called independently.

The slot is created only in the parent, after launchd's clone and readiness
handshake, before the permanent native privilege drop. Any future capture placed
there cannot be inherited by the already-created launchd process: the clone does
not share the descriptor table. This placement is necessary in addition to
`CLOEXEC`, which alone does not prevent fork inheritance.

After dropping native privilege, a populated handoff requires existing
non-dumpability and exact intended real/effective/saved native UID/GID. The reader's
`confinementStatus()` additionally checks filesystem IDs, zero effective,
permitted and inheritable capabilities, the capture PID, unchanged namespaces,
and actual non-dumpability. Errors leave the source and destination owners
unchanged. The helper never changes dumpability; only the existing empty startup
path retains the legacy setting. It refuses an observed dumpable state instead
of repairing it and concealing a possible earlier exposure. Capture and handoff
observations do not prove uninterrupted confinement across a native credential
transition; that remains a prerequisite for populating the actual startup slot.

Server validates the handoff in a member initializer before `WorkQueue` can
create workers, before loading installation declarations and before opening a
client socket. Its internal accessor rechecks the expected native identity and
reader confinement, clearing the output pointer on failure. The reader also
checks confinement for each retained observation and read; the accessor does
not grant guest filesystem access or export a native descriptor.

Run the focused ordinary-host control:

```sh
sh tests/run-startup-protected-generation.sh clang++
```

The driver compiles the actual helper header against an explicitly substituted
model capsule owning an ordinary `/dev/null` descriptor. Native identity,
dumpability changes, fork and descriptor closure are real; capsule capture,
namespace/capability admission and root protection are not represented as native
success. The model exists only in that test translation unit and cannot populate
the production type. Controls cover expected-ID refusal, existing dumpability
refusal, a model observation failure, reader refusal, atomic ownership transfer,
replacement refusal, empty owners preserving confinement, changed confinement before the Server transfer,
fork-copy rejection and final descriptor closure.

The separate protected-generation reader test uses the actual production types
for ordinary-caller capture refusal and the empty startup handoff. Successful
native-root capture still requires its real supported native environment; these
ownership controls do not substitute for it.
