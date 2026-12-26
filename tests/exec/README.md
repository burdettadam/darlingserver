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
| `check-capture` | Capture binding, nonforcing policy and transport cancellation | Supplied command lines and an inert descriptor over a socket pair |
| `check-enrollment` | Launcher and ExternalSupervisor enrollment | Separate process, pidfds, kernel credentials and real descriptor transfers |
| `check-observers` | NativePidfd and ExecNativeObservers | Live child, legacy fdinfo reader, task records and thread checks |
| `check-descriptors` | Standard descriptor messages and NativeStandardSnapshot | Local file descriptions, duplicates, reopen and flag changes |
| `check-credentials` | ExecCredentialCommit and ExecTransaction | Real DTAPE task credential code, pthread task fixture and controlled admission |
| `check-supervisor` | ExecSupervisor sampling and stale descriptor rejection | Kernel permission to inspect the test's own child |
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

Linux identifies sockets through SO_COOKIE and open file descriptions through
F_DUPFD_QUERY. Native enrollment needs SO_PEERPIDFD. Process identity uses
PIDFD_GET_INFO where supported. Unsupported kernels retain the procfs reader.
A permission denial is a failure, never a reason to accept weaker evidence.

The credential fixture can exercise an approved guest transition without
granting authority to the production loader. A successful snapshot cannot
rule out preexisting observers or changes between observations. Keep restricted
activation disabled until continuous protection is established. These tests
do not replace the installed supervisor, guest sudo and PAM acceptance gate.
