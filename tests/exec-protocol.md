# Matched ordinary managed-exec protocol controls

This increment connects Process-owned attempt identities to the managed loader.
It selects the particular pending attempt at replacement, postpones the
existing ordinary credential effect until loader completion, and refuses
legacy or mismatched handoffs. It does not decide executable ownership, grant
set-ID authority, define a new saved-ID formula, or qualify the full guest
fork/exec transaction.

## Production boundary exercised

The existing `mldr_path` request has a named protocol-version output. The existing
`checkout` request returns the assigned attempt and immutable Process identity.
The private loader value is the canonical decimal string
`1:<process identity>:<attempt>` under `__mldr_exec`. The shared header parses and
formats it without accepting zero identities, alternate versions, duplicate
entries or ambiguous numeric spellings. An environment carrier is an operation
identifier; it supplies no ownership or credential authority.

`ExecCheckin` requires the calling Process incarnation, its exact pending
attempt, valid architecture and main-thread role. It retires the old cohort,
establishes the ordinary replacement task and loader registration, and leaves
the existing ordinary exec credential effect pending. The unchanged legacy
`Checkin` cannot select a managed replacement. Active replacement also refuses
new checkout and credential/group mutation; reads still use committed state.

`ExecComplete` must carry the same active tuple after replacement preparation
is ready. The production implementation waits for a retained credential task
only outside the Process lock, then reselects the current task and active tuple.
Only a matching completion invokes the existing locked ordinary exec effect,
clears active state and emits `NOTE_EXEC`. Replayed, foreign, zero, stale or
premature completion cannot commit that effect.

The native task, thread and semaphore staging controls distinguish allocation
failure from successful publication. The old committed task remains intact if
a staging allocation returns null. Unpublished resources and retained objects
are released outside the Process and main Thread locks. These controls use
small native-object adapters; they do not execute duct-tape task construction.

## Source-bound Process and RPC controls

```sh
sh tests/run-exec-attempts.sh c++
ASAN_OPTIONS=detect_leaks=0 EXEC_ATTEMPTS_SANITIZE=1 sh tests/run-exec-attempts.sh c++
```

The driver extracts the complete production `notifyCheckin`,
`noteExecCheckout`, `noteExecFailed`, `notifyDead`, `credentials`, `setGroups`,
`beginExecReplacement` and `completeExecReplacement` bodies. It also extracts
the actual `Checkout`, `Checkin`, `ExecCheckin` and `ExecComplete` call handlers.
The production `Thread::_dispose` body is exercised by final native-thread
adapter release: unpublished and retired objects preserve the current context,
and exact-current disposal drops its final self-reference outside the Thread
lock.
The first argument chooses the compiler, defaulting to `CXX_FOR_BUILD`, then
`CXX`, then `c++`. The second argument optionally selects an alternative source
tree. CTest retains the existing `darlingserver_exec_attempts` registration.

The fixture uses native descriptors, pipes, pthread-backed C++ locks and
controlled dispatch of the real checkout callback. It retains the A-delayed /
B-complete / C-start regression and existing cancellation, cohort, registration,
overflow and monitor-setup rollback checks. New controls verify exact tuple
selection, rejection before state mutation, deferred ordinary completion,
writer exclusion, readable copied state, completion replay, cleanup-time death,
retained-task contention and reselection, and every native staging allocation.
Staging/disposal lock-availability observations use another thread and do not depend on
recursive locking behavior.

The task adapter records calls to the ordinary credential effect. It deliberately
does not reproduce the saved-ID formula or establish its guest visibility.
Monitor setup fault injection proves checkout-state rollback; the separately
registered monitor control covers real epoll registration. No successful host
assertion fills a guest qualification gate.

## Generated transport and shared-carrier controls

```sh
sh tests/run-exec-protocol-transport.sh cc
ASAN_OPTIONS=detect_leaks=0 EXEC_PROTOCOL_SANITIZE=1 sh tests/run-exec-protocol-transport.sh cc
```

The driver runs the selected source tree's actual RPC generator, compiles its
generated client wrappers with the existing native Linux socket hooks, and
includes the production `exec-transition.h` directly. The compiler defaults to
`CC_FOR_BUILD`, then `CC`, then `cc`. The optional second argument selects the
source tree. CTest registers `darlingserver_exec_protocol_transport`; both
exec registrations have a 30-second outer timeout and the fixtures have their
own 15-second alarms.

Real Unix datagram socket pairs and `SCM_RIGHTS` exercise `mldr_path` and
`checkout`. Matched replies carry the named version and full-width tuple.
Legacy short replies, oversized replies and unexpected descriptor replies
are rejected before output publication; unexpected received descriptors are
closed. Calls preserve the existing request fields, ancillary indices and
borrowed checkout descriptor. Descriptor counts and atomic-hook depth return
to their original values.

The shared parser controls cover the 64-bit limits, exact buffer capacity,
untouched outputs on error, canonical numbers, absent/duplicate/malformed
environment entries and exact private-name matching. The fixture does not
contain a second implementation of the parser. Historical-source adapters
supply wire bytes and unchanged method signatures only.

Generated transport includes suppress two pre-existing generator diagnostics
locally (`always_inline` without `inline`, and its unused FD counter on FD-less
procedures). The fixture itself is compiled with `-Wall -Wextra -Werror`.
This is a real new-client/old-reply size check, not an execution of an old
server binary or an unknown-RPC negotiation experiment.

## Reproducing the released baseline without moving a checkout

Run from the server repository:

```sh
baseline=$(mktemp -d)
git archive 4c6c93b349caae7735fd8b05c3daeb99193137f8 \
    src/process.cpp src/call.cpp src/thread.cpp scripts/generate-rpc-wrappers.py include |
    tar -x -C "$baseline"
sh tests/run-exec-attempts.sh c++ "$baseline"
sh tests/run-exec-protocol-transport.sh cc "$baseline"
```

Each baseline invocation is expected to fail; run them separately if the shell
uses `set -e`. The actual historical Process bodies still perform replacement
and the ordinary effect through legacy check-in. The adapter neither fabricates
a protocol implementation nor modifies those bodies. New native staging
controls only run when the selected source actually has the protocol methods.

On x86_64 Linux with Debian GCC/G++ 14.2.0-19, the released baseline produced
51 Process/RPC checks with 21 failed assertions and 37 transport checks with
7 failed assertions. These are failed assertions about the proposed contract,
not counts of independently diagnosed defects. Historical parser absence is
reported explicitly rather than replaced with a mirror implementation.

The current actual-source bodies pass **79/79 Process/RPC checks** and
**46/46 generated-transport/shared-parser checks**. Both suites also pass their
AddressSanitizer/UndefinedBehaviorSanitizer invocations above. Leak detection
was disabled for those recorded executor runs; no memory-leak qualification is
claimed. The two unmodified CMake registration blocks were also configured in
a small standalone project and passed **2/2 CTest cases**. That check validates
the registered commands, properties and configured compiler arguments; it is
not the complete darlingserver build.

## What still requires integration evidence

The loader and XNU caller have separate actual-source controls. Their coverage
does not make this fixture a full managed-image execution. The complete source
build, matched installed components, returning native-exec failure after
checkout, independent public-state observations, concurrent credential-source
generation handling and trusted executable ownership remain distinct gates.
In particular this increment provides no privilege-bearing credential candidate
or saved-ID proof beyond calling the existing ordinary implementation at the
validated completion point. Full guest acceptance requires its recorded CI
evidence and must not be inferred from these native controls.

All controls use existing project/public interfaces and independently written
adapters. No Apple implementation or binary instruction inspection is involved.
