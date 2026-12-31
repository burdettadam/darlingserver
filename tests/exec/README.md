# Develop execution components on Linux

The paired capture control exercises a distinct format-5 packet carrying
separate write-only and read-only rights. One cached bundle retains both
rights and their authenticated supervisor lifetime. The mode is fixed by
the first trusted internal operation and cannot change on a later image.
Legacy one-right capture and enrollment remain unchanged. Trusted startup
can select paired ownership, which Process preserves through fork and exec
with its image cancellation seal. Production enrollment still defaults to
legacy capture. The parent first-MachO fixture has a separate paired opt-in.

The supervisor group includes a native exec-event owner with a separate
pre-exec gate supplied by its caller. One worker owns ptrace and exact-child
wait events. It validates the pinned executable at each exec stop and consumes
each held generation once on resume. Creation events are refused and retired.
An explicit observation operation can instead hold a native fork from the last
resumed generation. It keeps both kernel stops and pidfds under the same tracer.
Other exec, interrupt and exit waits refuse while that pair is held. Matching
both pins establishes observed birth only. It supplies no child admission,
credential grant, channel handoff or continuation. Retirement drains both tasks.
After resume, the owner can interrupt and hold the same exec generation with
a fresh hold serial. A consumed ticket cannot release the later stop.
A queued exec event retires the reservation even when the executable inode
is unchanged. Optional acquisition stays on that worker throughout the hold.
Its immutable launch profile checks all native IDs, groups, zero capabilities
and a pinned user namespace before and after opening independent write-only
and read-only rights. An event can issue only one pair, even after reholding.
The required nonforcing boot policy and descriptor validators are shared with
the receiver. The operation neither resumes the child nor sends a response.
Retirement must drain termination events before reporting success. Destruction
only requests termination, so an uncertain retirement requires worker exit
to apply the kernel's EXITKILL guarantee to any unknown tracees.
These controls provide no launch authorization or production observer exception.

Run `dserver_native_exec_generation_test --capture` as the native supervisor
in the isolated Linux VM with `proc_mem.force_override=never` and the selected
scope-2 policy. The target and receipt receiver run as ordinary UID/GID 1001.
This exercises acquisition through the paired receiver, same-loader re-exec,
retirement and refusal. Missing native prerequisites return 77. It does not
qualify an installed production supervisor or authenticated sudo execution.

The capture group includes structural checks for the independent retained-image
read component. Its private fixture factory accepts an already acquired
read-only procfs descriptor. This isolated component test supplies no launch
authorization. The write-only capture interface is unchanged.

Run `dserver_retained_image_read_test --native` in the isolated Linux VM
with `proc_mem.force_override=never` to check protected pages, partial reads,
unmapped holes and target address-space exhaustion. The default invocation
does not qualify those native semantics.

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
| `check-phases` | Process admission, observer and standard descriptor checks | Compiled production methods, controlled owners and real local descriptors |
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

Build the phase fixture once to work on an individual check. The executable
accepts `admission`, `observers` or `descriptors`. Run `check-phases` to
exercise all three. Both CMake builds and the standalone shell runner use
the same production method extractor.

```sh
cmake --build build/exec --target dserver_exec_admission_test
build/exec/dserver_exec_admission_test descriptors
```

The supervisor test creates a launcher and a waiting child. It checks
reopening the same inode, duplicating a shared description, changes to
status and close-on-exec flags, a new launcher worker, malformed packets,
replay and child exit. Pipe EOF verifies that observation, cancellation
and timeout release the supervisor's copies. Run it without starting Darling.

```sh
cmake --build build/exec --target check-supervisor
```

Linux identifies sockets through SO_COOKIE and open file descriptions through
F_DUPFD_QUERY. On EINVAL, KCMP_FILE compares the same held descriptors
within the calling thread. Native enrollment needs SO_PEERPIDFD. Process identity uses
PIDFD_GET_INFO where supported. Unsupported kernels retain the procfs reader.
A permission denial is a failure, never a reason to accept weaker evidence.

The credential fixture can exercise an approved guest transition without
granting authority to the production loader. A successful snapshot cannot
rule out preexisting observers or changes between observations. Keep restricted
activation disabled until continuous protection is established. These tests
do not replace the installed supervisor, guest sudo and PAM acceptance gate.
