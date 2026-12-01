# Sticky credential-change taint

This change records known credential-change taint in the authoritative task
state. It adds no RPC, client syscall behavior, set-ID execution, or fork
reservation activation. It does not complete guest `issetugid` compatibility.

## Public contract and scope

Apple's public [issetugid(2) manual][issetugid] describes taint after a change to
any real, effective or saved user/group ID, and inheritance through fork. It
also describes taint when set-ID execution grants additional privileges and
reset after a qualifying execution with privileges cleared.

This preparation implements the ID-change and inheritance portions. The
current server exec path has no trusted set-ID or clean-exec provenance, so it
preserves known taint. It deliberately does not infer a clean reset from equal
IDs or from a client claim. As a consequence, a tainted task remains tainted
after an execution that would qualify for reset on Darwin. That compatibility
gap remains open until authoritative exec policy can distinguish those cases.
An unchanged untainted task remains untainted; this is not a claim to detect
additional privileges from a not-yet-implemented set-ID exec path.

## Implementation

`dtape_task::credentials_tainted` is protected by `xnu_task.lock`, together with
the six IDs and Mach tokens. The central task credential initializer explicitly
sets the initial value and copies a parent's value under the same lock as the
rest of that snapshot. Production `dtape_task_create` uses that initializer even
though its allocation is not zero-filled. The credential host fixture uses the
same initializer and mirrors the new field.

An accepted typed setter marks the flag only if an ID actually changes. Queries,
denied or invalid requests, unsupported operations, and genuine no-ops leave
it unchanged. Synchronizing a token after a no-op does not itself taint. Legacy
collapsed writes use the same six-ID comparison and retain their existing wire
format, permissive policy and token-publication behavior. Restoring the original
IDs never clears existing taint.

`dtape_task_is_tainted` reads the known state under the task lock while its
caller retains the task. It is an internal helper; it must not be called while
holding a native server lock because acquiring the task lock can suspend.
Current exec handling continues to save effective IDs and preserves this flag.

## Tests and remaining validation

The existing credential test binary supplies the new CTest case
`darlingserver_credential_taint`. It also strengthens the existing operation
matrix and concurrent parent-copy check:

```sh
tests/run-host.sh credential_taint
tests/run-host.sh credential_operations
tests/run-host.sh task_credentials
```

The focused tests change each of the six ID fields, exercise typed and legacy
writes, and check saved-ID-only taint when no Mach token changes. They cover
no-ops, explicit initialization of dirty storage, independent child state,
fork inheritance, restoration that stays tainted, denied operations, and current
conservative exec preservation. The operation matrix also verifies that failed
requests do not taint initially clean fixtures.

These host tests run the real credential implementation with a native pthread
task lock. They do not validate guest syscall routing, set-ID image provenance,
the documented clean-exec reset, or full fork lifecycle. Those remain separate
activation requirements; no expected guest failure is inverted or suppressed.

[issetugid]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/issetugid.2.html
