# Guest credential state preparation

This document preserves the original credential-state preparation component and
the token-policy audit of composed server
`f49bb60910dc7661624235d4ab63b33e69efdc7d`. Those sections describe that baseline,
not the later implementation. The separate [guest token coherence change](credential-token-coherence.md)
activates consistent guest initialization and internal legacy updates, with an
explicit kernel construction route and a reviewed migration of preparation
expectations. It does not complete fork, set-ID exec or sudo qualification.

The preparation component introduced storage for real, effective and saved user
and group IDs without activating separate guest setters or a new privilege
policy. At that stage, the `uidgid` RPC retained its wire format, previous-value
return convention, unsigned-ID handling and permissive identity changes. A
legacy change updated all three IDs in the selected tuple, matching the collapsed
identity exposed by those clients. The later [typed operations](credential-operations.md)
and [legacy RPC closure](legacy-uidgid.md) supersede that guest-callable policy;
the internal legacy helper retains its calling convention. The coherence change
explicitly updates its earlier token expectations.

At the preparation baseline, `dtape_task_initialize_credentials()` initializes the kernel/initial guest state
or copies a parent snapshot while holding the parent's task lock. It preserves
the existing security and audit tokens and assigns the child's PID. The legacy
setter updates only the effective-ID audit fields and notifies the
message queue as before. Security tokens and real-ID audit fields are preserved.

The preparation component deferred alignment of every token with the six-ID
state to a matched activation change: changing a security token can change Mach
authorization. Later components add checked writers and readers, but initial
guest tokens and the internal legacy helper preserved that behavior through
`f49bb609`. The baseline contract audit below identifies the gap repaired by the
separate coherence change.

`dtape_task_get_credentials()` copies the six IDs under that same lock.
`dtape_task_credentials_on_exec()` records the effective IDs as saved IDs. The
existing successful-exec branch in `Process::notifyCheckin()` calls it after
creating the replacement task. The checkout and failure paths do not call it.

Known ID-change taint is stored and inherited under the same task lock. The
scope, tests and deliberately incomplete clean-exec reset are documented in
[credential-taint.md](credential-taint.md).

The process constructor retains its selected parent task while holding the
parent Process lock. It uses that same retained task for credential/task and
dyld inheritance. After dropping the Process lock, a scope guard schedules its
release in a kernel microthread, including when construction throws, and keeps
the parent Process context alive until cleanup completes. This protects the
snapshot's storage if a parent exec replaces its current task or the parent
exits after retention. A selected parent already marked dead or lacking a task
is rejected with `ESRCH` through the existing registration failure path, before
attempting to retain it. That path currently drops the check-in; it does not
send the child a new error reply. This does not choose the credential state at
the instant of the guest's fork; a fork-time reservation is still needed.

## Tests

The CTest name is `darlingserver_task_credentials`:

```sh
cmake --build build --target dserver_task_credentials_test
(cd build && ctest -R '^darlingserver_task_credentials$' --output-on-failure)
```

For a standalone host run, without configuring all of Darling:

```sh
tests/run-host.sh task_credentials
```

The test compiles the real `duct-tape/src/task-credentials.c` with a small task
container and a real pthread mutex. It checks initialization, legacy return
values, the unchanged-value sentinel, high unsigned IDs, coherent guest tokens,
snapshot inheritance, successful-exec saved IDs and independent parent state.
Concurrent reader/writer loops exercise complete UID/GID updates and parent
snapshot copying. The notification stub reacquires the task lock to catch a
notification sent while its caller still holds that lock.

The existing `darlingserver_process_fork_architecture` test also runs the real
process constructor with an injected parent-task replacement at the inheritance
boundary. It checks that both inheritance operations use a live, retained task,
that dead or taskless parents are rejected, and that normal completion and
exceptions queue cleanup that retains the Process context and releases the
extra reference.

The token contract is retained separately in
`task_credential_tokens_test.c`. It is opt-in in the standalone server CMake
configuration; the integration qualification configuration explicitly enables
it as a required, failure-preserving gate:

```sh
cmake -S . -B build -DDSERVER_TEST_CREDENTIAL_TOKEN_ACTIVATION=ON
cmake --build build --target dserver_task_credential_tokens_test
(cd build && ctest -R '^darlingserver_task_credential_tokens$' --output-on-failure)
# Or: tests/run-host.sh task_credential_tokens
```

At `f49bb609`, this fixture fails: its initial guest task keeps the kernel
security token, and its direct legacy-helper transition leaves the security-token
effective IDs and audit real-ID fields stale. Accepted typed setters already
align those fields. The fixture's expected values describe the intended
activation behavior; the test is not inverted or marked `WILL_FAIL`. The
coherence change leaves this fixture byte-for-byte unchanged. Its before/after
host result is recorded separately; enabling it alone never changes policy.

These host tests do not validate a running server, guest syscall dispatch,
message-queue token publication, loader execution or complete fork semantics.
A matched full core build, host CTest suite, fresh-prefix startup and guest
credential/lifecycle tests remain required before integration is accepted.

## Current token-activation contract

This section is the retained source audit of `f49bb609`, before the separate
coherence change. Its historical failures and conflicting preparation
expectations are evidence, not requirements to preserve stale production state.

The fixture creates a task with PID 42 and no parent, then calls the internal
`dtape_task_uidgid(task, 501, 20, ...)` helper directly. The source at `f49bb609`
has the following behavior:

| Check | Activation expectation | Preserved preparation behavior |
|---|---|---|
| Initial guest security UID/GID | `0:0` | Six IDs start at zero, but the security token is the distinguished kernel value `0:1`. |
| Security effective IDs after the legacy update | `501:20` | The security token remains `0:1`. |
| Audit real IDs after the legacy update | `501:20` in words 3/4 | Those words remain zero. |
| Audit effective IDs after the legacy update | `501:20` in words 1/2 | The legacy helper updates those words. |

The [published qualification report][activation-evidence] preserves an earlier
observed execution with three failed assertions and the effective-ID audit
assertion passing. The table above explains that result from source. No tests
were rerun for this documentation audit, and this is not an outcome for any
active or later integration run. The helper has no current production caller;
the [closed legacy RPC](legacy-uidgid.md) never invokes it.

The preparation fixture at `f49bb609` in `host/task_credentials_test.c` explicitly
expects a legacy update to leave the security token and audit real IDs stale.
Its token-reader mode also uses that helper to construct a stale root security
token while the authoritative effective UID is 501. Those expectations conflict
with activation's requirement that the same helper align those fields. They
are obsolete as activation targets but remain evidence of the earlier
preparation policy and reader regression in the published baseline.

An unconditional production synchronization change cannot satisfy both policies
with every assertion unchanged. A coordinated activation must review and
reconcile this phase-specific test contract while preserving the historical
evidence and the stale-token authorization regression. Test-specific token
behavior keyed to a PID or test executable solely to satisfy the opposing
fixtures is not a valid resolution. Neither is disabling, inverting or silently
weakening an assertion. The original audit did not waive any failed activation
expectation. The later coherence change preserves those assertions and injects
adversarial stale tokens explicitly for the reader regression.

### Trusted kernel and guest construction

At `f49bb609`, `dtape_task_initialize_credentials` has one direct production caller, inside
`dtape_task_create` in `duct-tape/src/task.c`. Its construction routes differ:

| Construction route | Required role distinction |
|---|---|
| `dtape_task_init` calls `dtape_task_create(NULL, 0, NULL, arch)` | Creates the actual kernel task, whose distinguished kernel token must remain intact. |
| `Process::kernelProcess` uses `KernelProcessConstructorTag` | Attaches the server kernel Process context to the already-created kernel task through the special existing-task return. |
| Normal Process construction passes its retained parent task, or NULL | Creates a guest task. The first guest may have no parent, so NULL does not imply kernel role. |
| Successful exec creates a replacement from the old task | Creates another guest task and then records effective IDs as saved IDs. |

Activation must select the role at the trusted internal construction boundary,
not from effective UID zero, a missing parent, or a guest-selectable request
field. Those distinct construction sites provide a place to carry a trusted
role; the initializer currently receives only the task and its parent. An
NSID-based implementation would also have to establish its registration
authority. Do not alter `KERNEL_SECURITY_TOKEN_VALUE` to make an ordinary guest's
root IDs appear correct.

Guest security effective IDs and audit effective/real IDs must consistently
reflect the authoritative credential snapshot. Unrelated audit identity/session
fields and the new task's PID must retain their intended meanings. Inheritance
from the kernel must not copy its distinguished sender identity into a guest;
ordinary guest fork and exec must preserve coherent guest tokens. An accepted
typed setter already aligns the relevant fields under the credential lock, but
that does not repair every initial task or establish fork-time inheritance.

## Remaining coordinated activation

The originally required typed RPC, atomic single-ID transitions and locked
token readers now exist as separate composed components. They preserve existing
RPC numbers, validate setters and publish changed tokens after unlocking.
Current-token copying does not reconstruct or repair stale stored token fields.
The separate coherence change resolves the initializer/internal-helper contract
without reopening the legacy write route. Paired operations and libc wrapper migration
remain unresolved; no undocumented saved-ID rule is inferred here. All clients
must share server-authoritative state rather than adding unsynchronized real-ID
or saved-ID caches.

The current process constructor chooses its parent at child check-in. Locking
that parent's snapshot avoids torn state, but does not select the state at the
instant of fork. Another parent thread can change credentials before check-in;
if the original parent dies, a reaper is not an appropriate credential source.
The activation change therefore needs a reserved server-owned fork snapshot and
a lifecycle protocol that keeps it alive until the child is registered.

Set-ID exec needs a validated executable descriptor and the shared guest file
ownership model. Apply the resulting effective-ID changes before committing
saved IDs for the successful image. The client may not supply an authoritative
owner ID or use an unchecked pathname as proof. Also cover `issetugid`,
supplementary groups, ordinary exec, failed exec, script handling and host-image
exec. None of this preparation changes Linux credentials or grants access to
host-root-owned files.

During preparation, enforcing credential restrictions was identified as
incompatible with the old fake-sudo entry path. The composed source now enforces
the checked setter policy and closes legacy RPC writes. Do not restore the
permissive route to recover shim bootstrap. The implementation, activation
expectations and lifecycle tests must use a reviewed, consistent policy before
the replacement is considered complete.

## Provenance

The storage and lifecycle work follows Apple's public
[setuid manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setuid.2.html),
[execve manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/execve.2.html),
and [fork manual](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/fork.2).
The complete taint contract, including the remaining exec work, is described by
the public
[issetugid manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/issetugid.2.html).
The Mach token layouts and kernel-token constants are existing public headers
already present in this repository. The legacy compatibility assertions come
from the existing `uidgid` implementation and its RPC contract.

For the original preparation component, implementation and test fixtures were
written without copying an external implementation. No Apple binary inspection,
restricted source or corecrypto material was used.

The baseline documentation audit used this public fork's
[credential implementation](../duct-tape/src/task-credentials.c),
[task construction](../duct-tape/src/task.c),
[Process construction and exec](../src/process.cpp),
[server startup](../src/server.cpp),
[RPC handlers](../src/call.cpp), and the then-unchanged host fixtures
([preparation/readers](host/task_credentials_test.c) and
[activation](host/task_credential_tokens_test.c)). It preserves the earlier
published execution evidence separately from source findings. This audit adds
no implementation, test result, public API interpretation or saved-ID inference.

[activation-evidence]: https://github.com/burdettadam/darling/blob/3437980009123b99932f01dc2b3509cecc3f6ddf/tools/upstream-sudo/CREDENTIAL-COHORT-2026-12-01.md#pending-token-activation
