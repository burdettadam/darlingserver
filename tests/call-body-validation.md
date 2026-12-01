# Validate request bodies before dispatch side effects

`Call::callFromMessage` already rejected incomplete ordinary request bodies,
but only after process and thread registration. A short checkin reached its
body fields before that check, and the special push-reply path never reached
the ordinary-call check. A rejected ordinary call could also have created
registry entries or replaced an existing thread's reply address.

The fixed-body size check now runs after header and native-UID validation and
before registration, descriptor extraction, or thread mutation. It reuses
`DSERVER_CONSTRUCT_CASES`, which is generated from the existing RPC list,
and explicitly covers the special push-reply structure. Trailing bytes retain
their existing acceptance behavior.

The already-supported short sigprocess envelope is expanded first, with the
header pointer refreshed after vector resizing. Its exact supported legacy
size remains accepted. S2C replies have consumer-specific shapes, so they
still reach the existing waiting consumer unchanged; this change does not
invent a fixed ordinary-call layout for them.

## Reusable regression coverage

`darlingserver_call_body_validation` uses the existing call-dispatch fixture
and compiles the actual dispatch function. The Process, Thread, Message and
registry objects are stand-ins. The fixture uses real private pipes to check
that rejected requests retain descriptor ownership until Message cleanup.
It exercises incomplete checkin, sigprocess and push-reply bodies, an
incomplete header, an invalid call number, and in-flight S2C replies.

Every malformed case is tried both before and after registration. Assertions
cover rejection, unchanged registries, no descriptor extraction, unchanged
reply address and pending-call state, no saved reply, and pipe-writer cleanup.
The existing peer-UID, peer-PID, thread-owner, push-reply, fork-checkin,
legacy-sigprocess and refused-pending-call suites remain independently
registered and retain their assertions.

## Before and after, December 1, 2026

The new fixture was run against unchanged server integration
`7ee07f4515847e41429dd9706d30cf61d84d6dae`. It reported twelve side-effect
assertion failures for malformed sigprocess requests, then AddressSanitizer
reported a heap-buffer-overflow while the dispatcher read the body of a
header-only checkin. The test exited with status 1. The abort prevented the
remaining baseline cases from running; it is not a complete baseline count.

With this patch, the new fixture passed all 136 assertions under ASan/UBSan.
The seven existing call-dispatch fixtures also passed. Leak detection was
disabled because the executor does not support it; this is not evidence of
leak-freedom.

```sh
ASAN_OPTIONS=detect_leaks=0 tests/run-host.sh call_body_validation
# For the before comparison, pass an unchanged source checkout as argument 2.
```

These are host dispatch tests. They do not qualify real guest transport,
fork-time credential capture, descriptor validity beyond message ownership,
process registration authority, set-ID exec, or sudo replacement. The existing
full integration run remains necessary for the combined runtime.

## Provenance

The change follows Darling's existing generated RPC structures and dispatch
ownership rules. The fixture and checks are independently written from those
interfaces. No external implementation, restricted Apple material, or
disassembly was used. The pre-existing legacy sigprocess handling was moved
without adding a compatibility rule.
