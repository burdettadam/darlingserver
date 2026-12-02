# Guest token coherence

This component makes an ordinary task's security and audit identity fields agree
with its authoritative six-ID credential state at creation and after an accepted
internal legacy update. It preserves the actual kernel task's distinguished
token through an explicit internal construction route. It does not change the
single-ID permission rules, enable paired-ID operations or reopen guest legacy
RPC writes.

The baseline is composed production source
`f49bb60910dc7661624235d4ab63b33e69efdc7d`, with its separate documentation audit
at `48ab1ff6954d047f5ba44e7045a18444539da77f`. The
[completed fork integration run](https://github.com/burdettadam/darling/actions/runs/46757311624)
passed 125 of 126 host CTests. Its enabled activation fixture retained three
failures: the initial guest security token, the security token after an internal
legacy update, and the audit real IDs after that update. The audit effective-ID
assertion already passed. These results remain historical failures; this change
neither removes that fixture nor changes its expected values.

## Implementation and authority

One private projection helper writes security words 0/1 from effective UID/GID,
audit words 1/2 from those effective IDs, and audit words 3/4 from real UID/GID.
Saved IDs remain server credential state; they are not additional token words.
The helper preserves audit identity, session and other fields. Its caller must
hold the credential lock or be constructing an unpublished task.

| Path | Current behavior |
|---|---|
| Guest initialization | Copy a retained parent's credentials, taint and full tokens under its lock, or start with zero IDs. Project the guest identity fields, then set the child's audit PID before enabling its IPC space. |
| Internal legacy mutation | Preserve collapsed tuples, `-1` unchanged sentinel, high unsigned IDs and previous-value returns. Project all identity fields under lock and keep sticky taint. Publish each requested legacy update once after unlocking, as before. |
| Accepted typed mutation | Reuse the same projection under lock. Publish only changed token fields after unlocking. An ID no-op can repair a deliberately stale token without creating taint. |
| Credential GET, legacy query, token snapshot | Read under the existing lock without token repair, taint changes or notification. |
| Exception authorization reader | Continue to use authoritative effective UID, even if a test injects a stale privileged token. |

The general `dtape_task_create` always creates a guest. A missing parent, NSID
zero or effective UID zero never confers kernel role. `dtape_task_init` is the
only caller of the private allocator with the kernel flag set. That path uses a
separate kernel initializer and leaves `KERNEL_SECURITY_TOKEN` unchanged.

The tagged kernel Process uses `dtape_task_attach_kernel_context` to take the
existing owning reference. Attachment requires prior kernel initialization, a
nonnull context and no previous context. It neither allocates a new task nor
adds a reference. Normal Process construction and successful exec continue to
call the guest creator; ordinary parent retention and deferred reference cleanup
remain unchanged. The [construction fixture](task-construction.md) exercises the
actual allocation, initialization and attachment functions.

This structural separation is not a claim that the previous NSID-zero path was
a demonstrated guest takeover. In the examined server startup, the kernel
Process is registered at NSID zero before message reception. An existing Process
entry must pass the managed-call host-PID check before thread creation. Broader
registration authority and a reserved fork-time parent snapshot remain separate
work; this component does not claim to complete them.

## Explicit test-policy migration

The original activation file `host/task_credential_tokens_test.c` is unchanged,
with SHA-256:

```text
f68582c3f148aafc162c8dc99bf25d7acfe461197176dceaf6406bc89973eb18
```

The earlier passing preparation fixture required a legacy update to leave token
fields stale. That phase-specific expectation cannot coexist with the activation
fixture's coherent-token requirement. The preparation checks now explicitly use
the separate kernel initializer for the real kernel and check coherent tokens
for guests and legacy mutations. Kernel constants, six-ID transitions, high-ID
handling, parent snapshots, taint, permission failures and locking assertions
remain covered.

Adversarial stale state remains an explicit input in the reader and operation
tests. It is no longer produced by depending on a broken writer. Those checks
require no read-side repair, no notification, and no effective-root authority
from a stale kernel token. A stale parent's child is normalized without altering
or notifying the parent. Unrelated audit fields remain intact.

## Focused host evidence

Before editing production, the unchanged activation fixture failed its three
known assertions; preparation and token-reader modes passed. After the change,
the following real-implementation modes pass with AddressSanitizer and
UndefinedBehaviorSanitizer:

| `tests/run-host.sh` mode | Passed assertions |
|---|---:|
| `task_credentials` | 29 |
| `task_credential_tokens` | 4 |
| `credential_operations` | 135 |
| `credential_token_readers` | 10 |
| `credential_taint` | 28 |
| `process_credentials` | 14 |
| `legacy_uidgid` | 31 |
| `credential_taint_query` | 23 |
| `fork_snapshot` | 12 |
| `supplementary_groups` | 41 |

The separate construction fixture additionally covers initialization, attachment,
guest creation, inheritance, replacement and allocation failure; its before/after
counts and stand-in boundaries are documented with that fixture.

Two deliberate changes to temporary production-source copies confirm that the
migrated assertions remain sensitive: reading the security-token UID instead of
authoritative effective UID fails two token-reader assertions; repairing tokens
inside typed GET fails three operation assertions. Neither mutation is present
in production. These controls test specific failure sensitivity, not a complete
older runtime.

The local executor's ptrace environment prevents LeakSanitizer's exit check, so
local runs disable leak detection only; ASan and UBSan remain enabled. Initial
compiler-path and LeakSanitizer invocation failures were retained, then rerun with
the available compiler and this explicit limitation. The public CI sanitizer
configuration is not weakened.

## Qualification still required

Focused host results are not guest or sudo replacement qualification. A full
matching source build, host CTests, fresh-prefix startup, ordinary Mach IPC,
file/credential/group contracts, direct unchanged sudo, and bounded clean
shutdown remain required. The existing integration configuration keeps the
activation test enabled as a normal required test, never `WILL_FAIL`.

Fork-time state reservation, failed child registration, trusted set-ID exec,
complete clean-exec taint, paired-ID contracts, persistent guest ownership and
PAM/policy/session behavior remain open. Shared-queue attachment stays rejected;
locked token copying does not prove generation ordering for re-enabling it.
Host Linux credentials and ownership authority are unchanged. No shim bootstrap
or saved-ID observation is promoted to replacement evidence by this component.

## Provenance

The identity projection follows the existing public token layouts, existing
typed setter and [token-reader contract](credential-token-readers.md). Kernel
role and owning-reference handling follow the server's actual startup and
tagged Process construction. The public [Mach task-info manual](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_info.html)
describes the security-token query. Existing public Apple
[setuid](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setuid.2.html)
and [issetugid](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/issetugid.2.html)
contracts remain the basis of the unchanged authority and taint rules. No
external implementation, restricted Apple source, binary inspection or
undocumented saved-ID rule was used. No dependency is added.
