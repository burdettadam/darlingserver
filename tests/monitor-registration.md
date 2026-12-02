# Monitor registration and retirement

This component makes the existing monitor registry preserve its prior state
when container allocation or an epoll operation fails. It complements the
[managed exec attempt repair](exec-attempts.md): rolling back an exec attempt
cannot restore an independently damaged monitor registry. No exec protocol,
guest credential rule, event-loop dispatch policy or native privilege changes.

## Reproduced failure paths

The old `addMonitor` registered the descriptor with epoll and assigned its
`_server` pointer before appending to the active vector. A vector allocation
failure left the native registration published without active ownership and
retained the manually held registry mutex.

The old `removeMonitor` appended to the deferred vector and erased active
ownership before asking epoll to delete the registration. Failed deferred-list
allocation retained the registry mutex. A failed native deletion left the
original kernel registration intact but already removed the active entry,
again retaining the registry mutex. These are native source-bound control
results, not inferred successful cleanup of a guest runtime.

## Ordering and ownership

Both operations now use RAII locks in the existing registry-then-monitor order.
Monitor enable/disable methods take only the monitor lock; event-loop callback
dispatch does not hold either of these locks while calling the callback.

Registration reserves capacity in the active vector before `EPOLL_CTL_ADD`.
Removal reserves capacity in the deferred vector before `EPOLL_CTL_DEL`. The
small shared helper grows capacity geometrically and checks `max_size` before
growth. Doubling is bounded by half of `max_size`; the calculation neither
overflows nor relies on an unchecked `size + 1`.

An allocation failure occurs before the kernel operation. A failed epoll call
preserves the existing logical registration and propagates the native error.
After success, the remaining vector insertion/erasure uses available capacity
and nonthrowing `shared_ptr` copy/move operations. The vector membership and
monitor's `_server` pointer are updated while both locks remain held. RAII
releases both locks on ordinary, duplicate and exception paths.

Retired monitors remain owned by `_monitorsWaitingToDie` until the existing
end-of-event-batch clear. An event already returned by `epoll_wait` can therefore
still carry a valid monitor pointer while active-list lookup rejects the removed
entry. A callback that already obtained a strong reference retains that
ownership independently of deferred-list cleanup. Removal still wakes the event
loop after releasing locks. Duplicate registration and unregistered or repeated
removal remain no-ops.

## Native controls

Run from the darlingserver checkout:

```sh
sh tests/run-monitor-registration.sh c++
MONITOR_REGISTRATION_SANITIZE=1 ASAN_OPTIONS=detect_leaks=0 \
    UBSAN_OPTIONS=halt_on_error=1 sh tests/run-monitor-registration.sh c++
```

The optional second argument selects an alternative source tree. CTest registers
`darlingserver_monitor_registration` with a 30-second outer bound. The fixture
has a 20-second bound, and individual fault controls run in children with a
three-second bound. Missing native epoll/eventfd/pipe/fork prerequisites produce
an actual `BLOCKED` result and a nonzero exit, never a skipped success.

The driver extracts the actual reservation helper when present, `addMonitor`,
`removeMonitor`, and Monitor construction/enable/disable/descriptor methods.
The Monitor declaration and FD implementation are the real component files.
Only the surrounding Server shell is replaced with the same native container,
mutex and descriptor types. The full server bootstrap and event loop are not
executed by this fixture.

The controls use actual epoll sets, eventfds and pipe descriptors. They cover
successful registration/removal, duplicate operations, native `EEXIST` and
`EBADF`, active/deferred allocation failures, retry after failure, detached
Monitor methods, and availability of both locks from another native thread.
The deletion failure closes the Server's epoll descriptor while retaining a
duplicate of the same kernel object, so the original native registration can
be inspected independently after the real `EBADF` result.

A wrapper around `epoll_ctl` always performs the real native operation. One
control arms an allocation fault immediately after successful ADD or DEL; the
fault must remain unused when publication/retirement finishes. This confirms
that no throwing container allocation remains after the native state change.
Native queued event pointers and in-flight strong references are separately
checked through deferred cleanup and actual descriptor closure.

Fault cases run in isolated children because the historical implementation can
leave its mutex locked. Each child reports its assertions and exits without
destroying that potentially locked Server shell; the next control gets a fresh
registry. This avoids either repairing the old mutex in the test or treating a
blocked follow-up as a pass. It is not a leak-freedom test. The fixture suppresses
the existing Monitor constructor's initializer-order and enum-expression
warnings; registry methods and fixture code retain strict warnings. The native
allocation override is kept out of line so its standard malloc/free pair does
not trigger GCC's inlining-based mismatched-allocation diagnostic.

## Before and after

The baseline is server commit
`96c53841a43c26061b9a163bb82850efd2b9fe72`, which includes the separate exec
attempt correction and still has the original monitor methods. It can be tested
without changing the checkout:

```sh
baseline=$(mktemp -d)
mkdir -p "$baseline/src"
git show 96c53841a43c26061b9a163bb82850efd2b9fe72:src/server.cpp > "$baseline/src/server.cpp"
sh tests/run-monitor-registration.sh c++ "$baseline"
```

On x86_64 Linux with GCC 14.2.0, the baseline completed **29 checks with six
failed assertions**, including active-list allocation failure and failed native
DEL publication. No native prerequisite was blocked. The corrected component
passed **33 checks with zero failures and zero blocked controls**, normally and
under AddressSanitizer/UndefinedBehaviorSanitizer. Four additional follow-up
assertions execute only once the failed-operation locks and publication paths
are usable; the six original failing assertions remain required. Leak detection
was disabled for the recorded sanitizer invocation.

The full source build, server event-loop execution and guest integration remain
separate requirements. This change preserves the existing wakeup-write behavior
and does not promise recovery from unrelated server exceptions or external
descriptor misuse. The native controls do not qualify managed-exec credentials,
saved IDs, filesystem ownership authority or upstream sudo replacement.

## Provenance

The repair and controls were independently written against the project's
GPL-3.0-or-later server, Monitor and FD code and public C++ container/lock
semantics. Kernel behavior is checked through ordinary native epoll/eventfd/pipe
calls. No Apple implementation, restricted material, binary instruction
inspection or application-specific behavior was used.
