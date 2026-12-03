# Registry factory and publication exception safety

The production `Registry` template now scopes its reentrant factory lookups to
the actual registry instances whose exclusive locks this native thread holds.
An allocation-free stack guard records nested factories and restores the outer
scope on normal return or exception. A factory can still look up an existing
entry in its own registry; another registry's lookups still acquire that other
registry's lock.

Previously the per-entry-type thread-local boolean stayed set when a factory
threw. Later lookups on that thread bypassed locking. It also bypassed the lock
of every other instance of that template, and a returning nested factory cleared
the outer factory's reentrancy state.

Both `registerIfAbsent` and `registerEntry` now prepare the three potentially
allocating index slots before changing existing values or the entry's identity.
An allocation failure erases only the slots that this attempt created. It leaves
prior mappings, the candidate identity and the identity counter unchanged.
After preparation, the existing Process/Thread scalar identity setters and
nonallocating shared-pointer assignments publish the entry under the same lock.
Existing collision and successful-replacement behavior is preserved.

The candidate and displaced shared owners outlive the exclusive lock. In
particular, destruction of a failed factory result can call back into a registry
without trying to acquire a lock that the publication path still owns. This does
not roll back external side effects performed by an arbitrary entry factory.
Registry factories still run under their existing lock; no native wait, RPC,
fork observer or guest credential operation is introduced here.

## Focused controls

From the server component:

```sh
SANITIZE=undefined sh tests/run-host.sh registry
ASAN_OPTIONS=detect_leaks=0 SANITIZE=address,undefined sh tests/run-host.sh registry
```

The CTest registration is `darlingserver_registry`. The fixture directly includes
the actual `internal-include/darlingserver/registry.hpp`. Its two stub headers
only forward-declare Process and Thread; they do not implement registry behavior.

Real native threads hold a target registry lock across an explicitly gated
lookup to detect unauthorized lock bypass after a factory exception and across
distinct instances. Same-instance and nested-instance controls preserve
legitimate reentrancy, including unwinding an inner factory. Bounded isolated
native children make a deadlocking historical implementation a failed check
instead of an indefinitely hung test.

Allocation injection covers every allocation used by empty, populated and
replacement publication through both registration entry points. The fixture
checks all three indexes, unchanged unpublished identity and prior entries,
then retries to verify that failed publication consumed no identity. A failed
factory result's destructor also performs a registry lookup to verify release
after unlocking.

The current fixture passes **56 checks** with UBSan and with ASan/UBSan; leak
detection was disabled for the recorded ASan run. The same fixture against the
unchanged published registry header at
`32965c9cfba4bb11ce6ad562119355622b7e70fd` reports **44 failed assertions out of
56** and exits with status 1. Those counts include consequences of earlier
publication failures; they are not 44 independent defects.

These are ordinary host registry controls. They do not authenticate a native
birth, establish first guest-operation ordering, repair unpublished duct-tape
task ownership, or qualify guest fork/exec and saved-ID behavior. No libkqueue
receipt implementation is involved.
