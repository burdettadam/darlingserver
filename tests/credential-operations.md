# Typed guest credential operations

This experimental component branch adds a private server RPC for a coherent
six-ID query and atomic `setuid`, `seteuid`, `setgid` and `setegid` transitions.
The separately approved [pair contract](credential-pairs.md) adds `setreuid`
and `setregid` at the same task credential boundary.
It builds on the separately reviewed credential-state preparation. It does not
complete credential activation or qualify an upstream sudo replacement.

## Wire contract

The `credentials` RPC is appended after all existing calls. Its three request
fields are `uint32_t operation`, `first` and `second`. Operations are named in
`rpc-supplement.h`:

| Value | Operation | Operands |
|---|---|---|
| 0 | `dserver_credential_get` | Both zero |
| 1 | `dserver_credential_setuid` | New UID in `first`; `second` zero |
| 2 | `dserver_credential_seteuid` | New effective UID in `first`; `second` zero |
| 3 | `dserver_credential_setgid` | New GID in `first`; `second` zero |
| 4 | `dserver_credential_setegid` | New effective GID in `first`; `second` zero |
| 5 | `dserver_credential_setreuid` | Real UID in `first`; effective UID in `second` |
| 6 | `dserver_credential_setregid` | Real GID in `first`; effective GID in `second` |

The reply contains six `uint32_t` fields, in order: `real_uid`, `effective_uid`,
`saved_uid`, `real_gid`, `effective_gid`, `saved_gid`. They describe one snapshot
at completion of the operation, not a series of independent getters. A rejected
request returns the unchanged snapshot. Missing processes return `-ESRCH` and
zero output fields, which callers must ignore on failure. Other errors use the
existing negative host-errno RPC convention; clients translate at the syscall
boundary. No client-supplied credential tuple is authoritative.

Unknown operations and nonzero reserved operands return `-EINVAL`. Single-ID
operations reject `UINT32_MAX`: it is not an identity-setting operation's
unchanged sentinel. Other 32-bit IDs, including the conventional unsigned
representation of `nobody` (`UINT32_MAX - 1`), remain valid. Pair operations
use `UINT32_MAX` to leave an individual operand unchanged. Their approved
authorization and saved-ID behavior are recorded in
[credential-pairs.md](credential-pairs.md); matching clients must use a single
pair RPC rather than composing effective-only setters.

## Implemented transitions

The server validates from its own previous state, using effective guest UID
zero as the privilege condition. Effective group zero does not grant that
privilege. An accepted request updates the state and its related Mach token
fields under the same task lock. Failed requests change neither state nor
tokens. Group-list state is not modified by these ID setters.

The [Apple setuid manual][setuid] describes a complete user-ID transition for
guest root or when committing the current effective ID. Otherwise the real-ID
and saved-ID cases change the effective ID only. `setgid` applies the analogous
group transition but uses the caller's effective user ID to decide privilege.
The manual's return/error and standards sections include saved-ID restoration;
this also follows the referenced `_POSIX_SAVED_IDS` contract, whose modern text
is available in the [POSIX setuid specification][posix-setuid].

`seteuid` and `setegid` preserve real and saved IDs. An unprivileged caller may
select a current real, effective or saved ID; a privileged caller may select
any supported ID. This permits temporary privilege drops and rejects restoring
an unrelated or permanently discarded identity.

The operation preserves unrelated audit fields. Changed tokens are published
to shared queues after dropping the task lock, matching that notification's
locking contract. A query alone never repairs stored tokens, even if a fixture
deliberately makes them stale; an accepted typed setter aligns the token fields.

`Process::credentials` retains and selects the task under a shared Process
lock. It tries the task credential lock without suspending and, on success,
holds both locks through validation, mutation and the result snapshot. Exec
replacement takes the exclusive Process lock, so it either inherits that
completed transition or precedes selection of the replacement task. A busy
task lock makes the operation release the Process lock, wait on the retained
task and retry current-task selection without applying a transition twice.
This avoids both a successful update lost on a retired task and holding a
native `std::shared_mutex` across a microthread suspension.

Both locks are released before shared-queue token notification; that callback
only takes the task lock and then its region lock. Final reference release also
runs outside the Process lock because task disposal can reenter the Process.
Its managed RPC runs in a kernel microthread, where reference cleanup can
perform IPC teardown. The caller holds the Process alive for the operation.

## Approved paired saved-ID rule

Apple's public [setreuid][setreuid] and [setregid][setregid] manuals describe
real/effective assignments, swaps and `-1` operands, but do not specify how the
saved IDs change. The [POSIX pair specification][posix-pair] supplies a saved-ID
rule, but it does not establish that Darwin's extensions use that rule.
The native public-API matrix and explicit 2026-12-03 development approval now
support the isolated [pair inference](credential-pairs.md): after a successful
atomic pair, saved becomes the resulting effective ID. The evidence limits,
conservative real-ID permission boundary, historical unsupported-test receipt,
matching client requirements and independent runtime gates are recorded there.
Backend support alone does not qualify the client wrappers or guest runtime.

## Tests and activation boundary

The existing real-implementation credential fixture is reused, avoiding a
second fake task or lock model. Run the new cases with:

```sh
tests/run-host.sh credential_operations
```

CTest registers the same compiled fixture as
`darlingserver_credential_operations`, with the original preparation cases
remaining `darlingserver_task_credentials`. Cases cover each implemented
transition, both privilege conditions, saved-ID restoration and permanent
drop, high unsigned IDs, invalid requests, exact error categories, unchanged
state on failure, token coherence, notification locking and concurrent updates.

`tests/run-host.sh process_credentials` and CTest
`darlingserver_process_credentials` additionally compile the actual Process
method with that same task implementation and pthread fixture. They force an
exec-style replacement while a setter waits, verify that only the replacement
receives the transition, and cover exit, task removal, both orderings of exec,
reference cleanup and notification outside the Process lock. A timeout turns a
native-lock/suspension deadlock into a test failure.

The replacement, publication, exit and removed-task checks all fail against
the preceding operations implementation, which retained the old task but
released the Process lock before applying its transition.

These tests use a real pthread lock and the actual task operation implementation;
they do not run a server or guest. The token-activation diagnostic calls the
internal legacy helper directly, without using the closed legacy RPC mutation
route. Its three failures at `f49bb609` are retained in the
[baseline audit](task-credentials.md#current-token-activation-contract). The
separate [coherence change](credential-token-coherence.md) fixes those causes
with this failing fixture unchanged and explicitly migrates the older passing
preparation expectations. No test is inverted or disabled.

The [legacy `uidgid` RPC](legacy-uidgid.md) now rejects writes and keeps its
read-only query on the checked Process path; the paired client must also reject
the unsupported thread-identity entry point. Before selecting this branch in a
qualified runtime, the coordinated work must audit token readers and
Mach authorization paths, reserve fork-time state, finish the child check-in
failure protocol, and implement trusted set-ID exec, taint and group behavior.
The current retained task protects storage across parent replacement, not the
credential state at the instant of a guest fork. Mixing new operations with the
internal legacy writer produced inconsistent tokens at `f49bb609`; the separate
coherence change now aligns them. The remaining lifecycle requirements are
activation dependencies, not accepted compatibility exceptions.

The separate [token-reader fix](credential-token-readers.md) supplies coherent
Mach token snapshots and effective-UID authorization reads for the compiled
entry points. Its lock proof and remaining runtime qualification are recorded
there; it does not complete the other activation dependencies.

The matching client must use these server results without an unsynchronized
credential cache. A full matched build, host CTests, fresh-prefix startup and
guest credential/IPC/fork/exec regressions remain necessary. No native host
credentials or filesystem permissions are changed by these operations.

## Provenance

Implementation and fixtures were independently written from the public Apple
manuals and POSIX standards cited below, plus the existing Darling RPC, task
lock and token layouts. No external implementation, restricted Apple source,
Apple disassembly or corecrypto material was used. No new dependency is added.

[setuid]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setuid.2.html
[setreuid]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setreuid.2.html
[setregid]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setregid.2.html
[posix-setuid]: https://man7.org/linux/man-pages/man3/setuid.3p.html
[posix-pair]: https://man7.org/linux/man-pages/man3/setreuid.3p.html
