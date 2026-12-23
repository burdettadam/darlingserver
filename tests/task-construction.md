# Trusted task construction

`darlingserver_task_construction` exercises the actual task creation functions
from `duct-tape/src/task.c` together with the real `task-credentials.c`. It checks
that guest task creation never selects the distinguished kernel role, including
with NSID zero, no parent or no Process context.

The fixture covers the explicit kernel initialization path, one-time trusted
context attachment, parentless guest creation before and after kernel startup,
guest creation while the kernel context is still unattached, inheritance from
kernel and guest tasks, and replacement creation using the parent's NSID. It
checks the tokens captured at IPC enablement, preserved kernel object/context,
reference acquisition across attachment, and task-allocation failure behavior.

## Running the fixture

```sh
tests/run-host.sh task_construction

cmake --build build --target dserver_task_construction_test
(cd build && ctest -R '^darlingserver_task_construction$' --output-on-failure)
```

CTest retains a 20-second timeout. The standalone runner uses the same source
and defaults to AddressSanitizer and UndefinedBehaviorSanitizer.

## Actual code and host stand-ins

`host/task-construction-inc.sh` copies the kernel-task global and complete
creation block through the line preceding `dtape_task_destroy`, without changing
the function bodies. The block includes `dtape_task_init`, the public creator,
the explicit attachment function, and the private allocator. Both translation
units use the same fixture task container, so the real credential code sees
exactly the objects created by the real routing code.

Host allocation and error-checking pthread mutexes are real. Allocation failure
is injected only at the task allocator. Native IPC/VM/importance/scheduler
objects and reference operations are small stand-ins. The IPC-enable stand-in
records the current tokens, allowing the test to observe initialization order;
it does not implement Mach IPC. The panic stand-in records the production fatal
path using `setjmp`/`longjmp`. An unexpected panic fails its case; it never turns
into a successful assertion. Cleanup releases the fixture's host allocations
and pthread objects rather than executing native task teardown.

Accordingly, these results do not qualify native IPC lifetime, kernel-port
authorization, production reference counts, Process registration, real exec,
fork-time reservation or a running guest. Same-NSID replacement here calls the
task constructor; it does not run `Process::notifyCheckin`. A complete server
build and guest/integration regressions remain separate requirements.

## Preserved negative control

The same fixture can use an older source checkout:

```sh
tests/run-host.sh task_construction /path/to/previous/server
```

When the previous source has no explicit context-attachment function, a fixture
adapter calls its original `dtape_task_create(NULL, 0, context, arch)` interface
for that operation. No assertion is removed or changed, and the extracted
production body remains verbatim. This adapter permits a behavioral comparison
instead of treating a missing new symbol as the negative control.

The recorded baseline used production source at
`48ab1ff6954d047f5ba44e7045a18444539da77f`, unchanged from
`f49bb60910dc7661624235d4ab63b33e69efdc7d`:

| Configuration | Result |
|---|---|
| Previous production source, ASan/UBSan | Exit 1; 15 failed checks out of 22 executed. |
| This change, same standalone fixture and sanitizers | Exit 0; all 33 checks pass. |
| Actual CMake/CTest 3.13.2 registration, `-O2 -D_FORTIFY_SOURCE=3`, ASan/UBSan | Target builds; 1/1 selected CTest passes, including all 33 checks. |

The baseline failures preserve premature kernel creation through attachment,
zero-NSID selection of the kernel object, parentless and inherited kernel-token
state, and the old allocation/attachment routing. Three unexpected production
panic paths end their individual cases before later checks can execute; those
checks are not counted as passes. The other cases continue.

The first local baseline and candidate invocations could not complete
LeakSanitizer's process-exit inspection because the executor is ptraced. Both
exit-1 diagnostics were preserved. The behavioral results above use local
`ASAN_OPTIONS=detect_leaks=0:halt_on_error=1` and
`UBSAN_OPTIONS=halt_on_error=1`; address and undefined-behavior checks remain
enabled. No leak-check result is claimed, and the committed runner does not
disable leak detection. GCC also reports its pre-existing ignored `flag_enum`
attribute warning from the public Duct-tape types header.

The numeric-zero cases establish the lower API's role boundary. They do not
demonstrate a current guest RPC takeover: startup registers the kernel Process
before receiving messages, and an ordinary sender naming that entry fails the
authenticated host-PID comparison. Claimed positive namespace IDs and fork
parent authority still need their separate registration/lifecycle work.

## Provenance

The fixture uses this public fork's existing task construction, credential
implementation, headers and testing conventions. It adds no public API
interpretation or saved-ID rule. No external implementation, restricted Apple
source or binary inspection informed it.

## Restricted replacement preparation

The exact selected credential plan selects a same-process replacement
constructor that drops both ordinary and privileged exception send rights
inherited by the new unpublished task. This happens before IPC enablement
and registry insertion; the old task's own rights and credentials are
unchanged. The controlled construction fixture verifies reference balance,
ordinary inheritance, unchanged pre-exec credentials/taint, and refusal of a
different process or kernel task. This is **candidate observer exclusion**,
not retirement of the old task's ports or authorization of privileged
credentials. The restricted admission and completion guards remain unchanged.

Restricted replacement now invokes the existing native task-death IPC
retirement on the exact retained predecessor after swapping the new
candidate, outside Process/Thread locks and before publishing readiness.
The selected attempt records this IPC-space retirement, and restricted
completion requires its receipt. Ordinary replacement does not take this
path. This is not a proof that outstanding native observers have all
retired or that authoritative standard-descriptor disposition is complete;
the ordinary-only admission guards remain in effect. The host fixture
checks ordinary replacement never executes the restricted retirement.
