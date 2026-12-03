# Ordinary Thread registration ownership

Ordinary client registration now follows the existing Process ownership pattern.
`Thread::prepare` first creates a shared C++ owner and a prepared kernel cleanup
job. The ordinary constructor performs its existing native thread discovery and
acquires no dtape objects. A failed allocation, missing native thread or unavailable
cleanup worker therefore leaves no native callback context behind.

The Call factory assigns the initial reply address while the pending Thread is
still resource-free. `Registry::registerIfAbsent` prepares all three index slots,
reserves a non-reused identity and invokes the existing before-publication hook.
`PendingRegistration::initialize` assigns that identity, creates the native thread
and its four semaphores, and inserts the completed Thread into its Process as the
last fallible operation. A NULL native result refuses registration with `ENOMEM`.
The semaphore initial counts remain one for the perform semaphore and zero for
the other three. Registry publication then consists of its existing non-allocating
assignments, after which Call commits the pending guard.

## Rollback and final disposal

An uncommitted pending owner posts its already allocated cleanup job after native
acquisition. The job destroys only the semaphores actually acquired and releases
the native thread on the narrow cleanup lane. The Thread keeps a self-reference
until the native object's actual final disposal, including when another native
reference outlives the first release. The existing cleanup worker provides the
allocation-free queueing and wakeup; this change does not create another worker.

`_dispose` clears the native pointer only when the callback names that exact
current native object, and moves its final C++ owner outside the Thread lock.
Callbacks for a predecessor or rejected exec candidate cannot retire a successor.
The ordinary `_scheduleRelease` callback likewise leaves pointer retirement to
`_dispose`; clearing it immediately after a non-final reference release would
prevent the later matching disposal callback from releasing its self-reference.

Process-list retirement compares weak ownership identities rather than only the
namespace thread ID. An older Thread can outlive a same-ID replacement. Its
destructor leaves a differently owned slot alone and accepts an already removed
slot, covering either retirement order. Only removal of its own last slot invokes
the existing Process death notification. The invariant against destroying a live
native thread that was never registered remains in place; failed ordinary
registrations reach their destructor after native disposal.

## Focused controls

```sh
SANITIZE=undefined sh tests/run-host.sh thread_registration
ASAN_OPTIONS=detect_leaks=0 SANITIZE=address,undefined sh tests/run-host.sh thread_registration
SANITIZE=undefined sh tests/run-host.sh call_thread_owner
sh tests/run-host.sh kernel_cleanup
sh tests/run-exec-attempts.sh
```

`darlingserver_thread_registration` is also registered in CTest. The fixture
compiles the whole production ordinary constructor, pending-registration methods,
Process membership/destructor, `_dispose` and `_scheduleRelease` bodies. It uses
the actual Registry template, PreparedKernelWork layout, native procfs discovery,
native locks and C++ shared/weak ownership. Its dtape resource services, cleanup
dispatch, surrounding Process layout, logging and unused StackPool storage are
stand-ins. The ptrace discovery fallback is refused in this fixture and remains
covered by the existing `thread_discovery` control. This is not a full server,
guest or real XNU teardown run.

The new source passes **35 checks** under UBSan and under ASan/UBSan with leak
scanning disabled. Controls cover every partial semaphore acquisition, NULL native
creation, late initialization exceptions, all three Registry index allocations,
Process-list allocation failure, same-ID retry before cleanup, extra native
retention, pending-owner move assignment, both replacement retirement orders,
exact-object disposal and preservation of native identity and semaphore counts.
All modeled resources and registry entries are accounted for at fixture exit.

The unchanged production bodies at server
`c0942ccd003b181db7ab389539a8e9e7914df695` execute **25 common checks with 16
behavioral failures**. An adapter supplies only the old one-phase entry API;
production bodies are not rewritten. Failed historical resources are recorded
before explicit fixture recovery. The two overlapping retirement orders run in
bounded native child processes so a historical destructor exception is retained
as a failed observation. The ten checks requiring the new pending-registration
API are reported separately from that common comparison.

The first baseline compilation exposed its existing signed namespace-ID
comparison under the fixture's strict warning flags. Both comparison builds now
use `-Wno-sign-compare`; that compilation attempt is not counted as a behavioral
reproduction. A separate ASan/UBSan attempt completed its behavioral checks but
LeakSanitizer failed with its reported ptrace environment limitation. Its failed
outcome is preserved; neither the later sanitizer pass nor the explicit resource
counts are described as a successful leak scan.

The existing Call thread-owner fixture passes **16 checks**, including new
preparation/address/Registry/initialization refusal and retry controls. Its
Process/Thread layouts remain stand-ins around the actual Call factory. The
cleanup dispatch regression passes **6 checks** (including 14 distinct startup
allocation refusals), and the existing exec-attempt fixture passes **146 checks**.
A separate host-only CMake build compiles and runs the two changed registration
targets through their actual CTest entries. A bounded GCC syntax check also
passes for the complete production `thread.cpp` and `call.cpp`, using their real
headers, freshly generated RPC headers and the native RT-signal generator. It
does not link or run the complete server. These results do not qualify guest
fork birth, managed-exec completion or privileged entry.

## Scope and remaining work

Kernel bootstrap constructors and their registration route are unchanged. Native
thread identity discovery, credentials, parent selection and general
`kernelAsync` scheduling policy are unchanged by the ordinary registration unit.
The following [general async ownership unit](kernel-async-ownership.md) adds
strong admission, prepared runner wake/retirement and explicit exception handling.
The subsequent [ordinary primary-release unit](ordinary-lifetime-ownership.md)
keeps the prepared release through successful registration and coordinates
Process and Thread death. Ordinary active-call wake preparation and full runtime
qualification remain separate work. The narrow cleanup lane still accepts only reference and
semaphore cleanup that does not wait for another job on that same lane.

Provenance: the implementation uses this repository's existing Process pending
registration, Thread disposal, Registry and prepared cleanup interfaces. The
controls derive from their resource-ownership and publication contracts. No
external implementation, restricted Apple material or new macOS behavioral quirk
informed this change.
