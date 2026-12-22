# Startup-owned directory references

`StartupDirectories` retains the two directory objects that the first-target
Root/kernel-overlay startup actually used: the installed lower supplied to the
kernel mount and the assembled prefix returned after the existing mount move.
`Server` owns the completed pair for its lifetime. This is internal registration
of native references; it supplies no guest ownership metadata or authorization.

## Binding and lifetime

In Root mode, `mountOverlayfs` optionally opens the configured installed lower
with `O_PATH | O_DIRECTORY | O_CLOEXEC` before making the mount request. A
successful open supplies `/proc/self/fd/<fd>` as `lowerdir` in both existing
attempts. The legacy first attempt requests `index=off`; only `EINVAL` permits
the existing retry without that option. The helper publishes its owned lower
descriptor only after `moveOntoPrefix` succeeds. Failure leaves the caller's
descriptor and binding-error outputs unchanged.

Before measurement, Root kernel-overlay startup tries to hold a user-opened
reference to the installation directory. When available, measurement, the
user mirror and mount assembly each reopen the configured path independently
and compare mount ID, device and inode with that reference. A mismatch
prevents the affected operation. Assembly cannot fall back to a pathname
once a reference has been selected. This checks the directory identity only.
It establishes neither immutable contents nor guest ownership.

If the initial user open fails or native mount IDs are unsupported, the
legacy route retains its optional binding. If that binding fails, the mount
uses the configured pathname and registration records `BindingUnavailable`
with the native error. Rootless, FUSE and NonRoot/copy retain their paths.

## Explicit indexed development profile

For an independently prepared, new disposable prefix, the recorded
`indexed-overlayfs` choice connects the existing ordinary overlay resume
walker and required-index mount helper to normal Root startup. It requires the
configured installed lower to be observed read-only across independent opens
and rejects the eager mirror stamp rather than migrating such a prefix. A
retry repeats the ordinary walk without overwriting existing entries or writing
the eager stamp. The mount requests the required indexed options exactly once;
a failure does not offer the legacy, FUSE or copy fallback to the launcher.

This is an opt-in development path, not the default for existing or writable
installations. A read-only view and a user-owned mode record do not establish
an immutable installation, guest ownership authority, completed guest exec or
PAM qualification. Migration of populated prefixes is not supported here.
The host controls exercise the extracted selection, mirror and mount-dispatch
code, including writable-source refusal, same-object binding, no fallback,
legacy stamp refusal and restart. The actual normal-path guest runtime
requires separate qualification on a suitable installed lower.

After a successful Root kernel-overlay assembly, the factory borrows the exact
lower descriptor and `mergedFd`. It opens `.` relative to each held directory
with `O_PATH | O_DIRECTORY | O_CLOEXEC`, then uses the existing `Object::pin`
validation and duplication. Both retained references are path-only, including
when the assembled input was originally opened for reading during setup. There
is no diagnostic-path reopen. Both objects are prepared in a private candidate;
the pair becomes available only after both succeed.

The raw lower binding is closed after that attempt. Before launchd entry, the
child explicitly resets its inherited pair. The actual Root clone uses
`CLONE_NEWPID | SIGCHLD`, without `CLONE_FILES` or `CLONE_VM`; closing those
child references cannot close the parent's copies. The parent closes its
original setup descriptors, performs its existing permanent privilege drop,
and moves the pair into `Server`. Moving the registration allocates nothing and
is `noexcept`. The immutable pair has no independently mutable credential state.

| State | Meaning | Admitted references |
| --- | --- | --- |
| `Empty` | Default, reset, or moved-from value | Neither |
| `RootlessUnavailable` | Rootless startup | Neither |
| `NonRootUnavailable` | NonRoot startup | Neither |
| `BackendUnavailable` | Root startup without this kernel-overlay path | Neither |
| `BindingUnavailable` | The optional pre-mount lower binding failed | Neither |
| `CaptureUnavailable` | Pair allocation or either native capture failed | Neither |
| `Captured` | Both actual setup references were retained | Both |

The factory preserves negative native errors from `openat`, descriptor
duplication, and `Object::metadata`. Allocation failure records `-ENOMEM`.
Unavailable `statx` or mount identity remains explicit (`-ENOSYS` or
`-ENOTSUP`); it does not introduce a less constrained metadata fallback.
Ordinary startup does not fail merely because this optional registration could
not be captured. A future authority consumer must reject every unavailable
state rather than use a partial pair.

## Scope

The binding starts at the actual kernel mount setup. It does not identify the
origins of directories mirrored into the upper tree beforehand. A retained
directory does not prove that arbitrary descendants came from the installation,
that their contents or metadata are immutable, or that an upper object is a
copy of a particular lower object. Native mount/device/inode observations are
valid only with the relevant references held; they are not durable object keys.

This change does not register the lower as a `MountDomain`, classify host
exports or client vchroots, select an installed-image generation, or introduce
an ownership database, persistent format, guest UID/GID/mode conversion, RPC,
access grant, or ownership mutation. It does not authenticate an installation's
guest metadata. Rootless/FUSE/copy availability is deliberately unimplemented
here; those ordinary startup modes retain their current behavior.

## Focused controls

Run from the darlingserver component:

```sh
sh tests/run-startup-directories.sh c++
sh tests/run-startup-directories.sh clang++
```

The driver compiles the complete current `startup-directories.cpp`,
`filesystem-object.cpp`, `prefix-setup.cpp` and `utility.cpp`. It extracts the
measurement, mirror and kernel mount helpers from `darlingserver.cpp`.
The fixture runs the mirror as the existing caller, substitutes the setup location and its
root-owned-directory checks, controls the native mount endpoints, and injects
selected lower-open, duplication, `statx`, and allocation failures. Other native
operations use the real interfaces. It does not perform privileged mounts or
qualify the actual Root namespace,
OverlayFS mount, `MS_MOVE`, privilege drop, full `Server` startup, or guest code.

The controls use real native directories, descriptors, `statx`, rename/unlink,
fork, and exec. They cover both capture stages, native error preservation,
missing mount metadata, allocation failure, descriptor zero, path-only and
close-on-exec flags, moves/reset, descriptor-number reuse, child-table cleanup,
and no descriptor leaks. At the controlled mount boundary, replacing the lower
pathname tests the actual helper's source binding. The same reference must
reach both existing mount attempts. Failed mount/move paths must roll back the
private binding; optional binding failure must permit ordinary assembly while
retaining explicit unavailability. Nonregistered mode must retain its previous
pathname behavior without claiming a bound source.

Observed on the ordinary native executor: **78 checks, zero failures** with
GCC/G++ 14.2.0 and **78 checks, zero failures** with Clang 19.1.7, both using
`-Wall -Wextra -Werror`. The Clang command used the existing extracted compiler:

```sh
startup_toolchain=/workspace/scratch/76273165e1ca/ipc-contract-validation/toolchain/root/usr
LD_LIBRARY_PATH="$startup_toolchain/lib/x86_64-linux-gnu" \
  sh tests/run-startup-directories.sh "$startup_toolchain/lib/llvm-19/bin/clang++"
```

Required native capabilities are prerequisites: their absence reports
`BLOCKED` and returns nonzero. Injected unavailability tests exercise the
production error states separately; they cannot turn an unavailable positive
control into a pass. The fixture has a 15-second process alarm and 3-second
child alarms. The registered CTest is `darlingserver_startup_directories`,
with a 30-second timeout and `FAIL|BLOCKED` failure expressions.
Its exact new registration declarations were also extracted unchanged into a
scratch CMake project: the registered CTest passed **1/1 in 2.03 seconds**. This
checks that command and its properties; it is not a full server build.

### Historical helper comparison

The new registration type did not exist at the historical head. The bounded
comparison therefore substitutes only the actual old mount helper bodies and
runs the same 29 mount-binding controls with a signature-only adapter. The
adapter cannot populate the new output descriptors or fabricate registration.
It does not claim to run an old server against the new interface.

```sh
startup_baseline=$(mktemp -d)
git show 514e05890d8881adbbbdbfc4d29fb07c65b0513d:src/darlingserver.cpp \
  > "$startup_baseline/darlingserver.cpp"
startup_baseline_status=0
STARTUP_MOUNT_ONLY=1 sh tests/run-startup-directories.sh c++ \
  "$startup_baseline/darlingserver.cpp" || startup_baseline_status=$?
test "$startup_baseline_status" -eq 1
rm -rf "$startup_baseline"
```

Observed historical result: **29 checks, 11 failures, exit 1**. The failures
show the pathname replacement reaching the old helper and the absence of an
owned lower binding or binding-error publication. The remaining controls keep
the old retry and error behavior visible. The current full 78-check run includes
these same 29 controls. No branch, checkout, mount option policy, ownership
policy, or guest qualification gate is changed by this comparison.
