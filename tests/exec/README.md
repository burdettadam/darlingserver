# Develop execution components on Linux

Run the following commands from the darlingserver checkout. From a Darling
checkout, first change to `src/external/darlingserver`. Use CMake 3.16 or
later, a C11 and C++17 toolchain, and Linux development headers. The build
does not configure the guest, loader, Composefs, PAM, or the full server.

```sh
cmake -S tests/exec -B build/exec
cmake --build build/exec --target check-credentials
```

Change the target to work on one responsibility at a time. Each target
builds its own dependencies and runs only the corresponding CTest label.

| Target | Production code under test | Host boundary |
| --- | --- | --- |
| `check-admission` | ExecAdmission, image classification and replacement prerequisites | In-memory metadata and exact credential plans |
| `check-capture` | Initial and replacement receipts, nonforcing policy and cancellation | Supplied command lines, inert descriptors, socket pairs and independent child and supervisor pidfds |
| `check-enrollment` | Launcher and ExternalSupervisor enrollment | Separate process, pidfds, kernel credentials and real descriptor transfers |
| `check-observers` | NativePidfd and ExecNativeObservers | Pinned parent and child, worker replacement, per-thread tracer checks and legacy fdinfo reader |
| `check-descriptors` | Standard descriptor messages and NativeStandardSnapshot | Local file descriptions, duplicates, reopen and flag changes |
| `check-credentials` | ExecCredentialCommit and ExecTransaction | Real DTAPE task code, plan and confirmation replacement before and during commit |
| `check-supervisor` | ExternalSupervisor replies and ExecSupervisor samples | Three local processes, kernel access to the test child, no installed listener |
| `check-native` | Filesystem listener and an already traced child | Optional host capabilities, with unavailable cases reported as skipped |

Run the whole component suite with the following commands.

```sh
cmake --build build/exec --parallel 3
(cd build/exec && ctest --output-on-failure)
```

A limited host can still run the policy, message and task tests independently.
For example, to check the packet format without any native socket or process
operations, build and run the standalone executable.

```sh
cmake --build build/exec --target dserver_supervisor_standard_protocol_test
build/exec/dserver_supervisor_standard_protocol_test
```

Run the capture tests without an installed supervisor or guest memory. The
receipt test uses the production cache with inert descriptors. It checks both
image types before and after child or supervisor exit, expired receipts, and
cancellation on either side of the first send.

```sh
cmake --build build/exec --target check-capture
```

The supervisor test creates a launcher and a waiting child under the test
supervisor. It checks admission and confirmation messages, a later image,
closed slots, per-slot CLOEXEC, unexpected descriptor transfers, wrong phase,
stale attempts, replay and child exit. Run it without starting Darling.

```sh
cmake --build build/exec --target check-supervisor
```

Linux identifies sockets through SO_COOKIE and open file descriptions through
F_DUPFD_QUERY. Native enrollment needs SO_PEERPIDFD. Process identity uses
PIDFD_GET_INFO where supported. Unsupported kernels retain the procfs reader.
A permission denial is a failure, never a reason to accept weaker evidence.

The credential fixture can exercise an approved guest transition without
granting authority to the production loader. A successful snapshot cannot
rule out preexisting observers or changes between observations. Keep restricted
activation disabled until continuous protection is established. These tests
do not replace the installed supervisor, guest sudo and PAM acceptance gate.
