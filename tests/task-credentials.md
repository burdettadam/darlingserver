# Guest credential state preparation

This branch introduces server storage for real, effective and saved user and
group IDs. It does not activate separate guest setters or enforce a new
privilege policy. The existing `uidgid` RPC keeps its wire format, previous-value
return convention, unsigned-ID handling and permissive identity changes. A
legacy change updates all three IDs in the selected user or group tuple, matching
the collapsed identity that current clients expose.

`dtape_task_initialize_credentials()` initializes the kernel/initial guest state
or copies a parent snapshot while holding the parent's task lock. It preserves
the existing security and audit tokens and assigns the child's PID. The legacy
setter still updates only the effective-ID audit fields and notifies the
message queue as before. Security tokens and real-ID audit fields are preserved.

Aligning every token with the six-ID state is deferred to the matched activation
change. Some Mach task-port authorization paths read the security token's
effective UID, so replacing its current kernel value changes permissions.
Keeping that correction separate lets this preparation retain current behavior
until the RPC, client, lifecycle and privilege changes are tested together.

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
values, the unchanged-value sentinel, high unsigned IDs, legacy tokens,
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

The pending token contract is retained separately in
`task_credential_tokens_test.c`. It is an opt-in diagnostic at this stage:

```sh
cmake -S . -B build -DDSERVER_TEST_CREDENTIAL_TOKEN_ACTIVATION=ON
cmake --build build --target dserver_task_credential_tokens_test
(cd build && ctest -R '^darlingserver_task_credential_tokens$' --output-on-failure)
# Or: tests/run-host.sh task_credential_tokens
```

It must currently fail: guest security tokens do not reflect the effective
UID/GID, and real-ID audit fields do not follow legacy transitions. Its expected
values describe the required future behavior; the test is not inverted or marked
`WILL_FAIL`. Enable it as a required gate when the coordinated change activates
the new token contract.

These host tests do not validate a running server, guest syscall dispatch,
message-queue token publication, loader execution or complete fork semantics.
A matched full core build, host CTest suite, fresh-prefix startup and guest
credential/lifecycle tests remain required before integration is accepted.

## Coordinated activation still required

The next component change should append a typed credential RPC, preserving the
existing call numbers. Each operation must validate and atomically apply the
documented transition under the task lock, then publish the resulting Mach
tokens. Token readers, including `TASK_AUDIT_TOKEN`, must copy coherent state
under the same lock. The new client must use that server state for all real/effective getters
and setters, including libc's current `setreuid`/`setregid` wrappers. Do not add a
client-only real-ID or saved-ID variable. Any cache requires invalidation across
threads, fork and exec.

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

The guest privilege policy remains an explicit integration decision. Enforcing
Darwin restrictions immediately would break the existing fake-sudo entry path;
retaining its unrestricted setter does not constitute secure authorization for
the replacement. The implementation and its tests must use the selected policy
consistently before the replacement is considered complete.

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

Implementation and test fixtures were written for this change; no external
implementation was copied. No Apple binary inspection, restricted source or
corecrypto material was used.
