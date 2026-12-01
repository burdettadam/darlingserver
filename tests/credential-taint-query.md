# Querying stored credential taint

This separate matched server/XNU change exposes the existing
[sticky credential-change state](credential-taint.md) to the guest `issetugid`
adapter. The former adapter compared current real and effective IDs. Restoring
equal IDs after a change made that comparison return zero, although the stored
taint remains set.

Apple's public [issetugid manual][issetugid] defines a 0/1 result, retained taint
after ID changes, inheritance by fork, and no error return. The query therefore
reads stored state each time. It neither reconstructs history from current IDs
nor caches a guest-side answer.

## Private wire contract

`credential_taint` is appended as call **119** after `credentials` (118). It
has no request operands and returns one `uint32_t tainted` field. Status zero
means the value is exactly 0 or 1. An error retains the negative host status
and supplies `UINT32_MAX`, which is not a valid taint value. Existing request,
reply and operation layouts are unchanged.

The handler only accesses `Process::credentials(GET, 0, 0, ...)`. A new optional
taint output on that internal method is populated only when the operation
succeeds. Missing/dead process or thread paths cannot return a successful clean
result. Existing callers omit the optional output and keep their behavior.

The matched XNU adapter uses `dserver_rpc_credential_taint` on every invocation.
Any nonzero status or value outside 0/1 takes the existing credential-getter
fatal path (`__simple_abort`). This is an internal transport/protocol failure,
not a new public errno return or a successful taint result. There is no fallback
to ID comparison, legacy mutation, or an assumed clean value.

## Task selection and locking

The existing `Process::credentials` loop remains the sole current-task boundary:

1. Its shared Process lock keeps the selected task current while a reference
   is retained and the task credential lock is attempted without suspension.
2. On success, the credential operation and optional taint copy run while
   **both the Process lock and task credential lock are held**. The new
   `dtape_task_is_tainted_locked` accessor does not lock or suspend.
3. On contention, the Process lock is released before the retained task is
   waited on. The loop then selects the current task again. It cannot return
   IDs from an exec replacement and taint from the retired task.
4. Token notification and final task release remain outside the native Process
   lock. A GET does not publish a token change.

The pre-existing blocking `dtape_task_is_tainted` now reuses the same accessor
under its own task lock. Its caller must still retain the task and hold no
native server lock. The RPC does not use that blocking wrapper or expose a raw
task pointer to its caller.

## Regression coverage

`tests/run-host.sh credential_taint_query` and CTest
`darlingserver_credential_taint_query` reuse the actual Process method, actual
task credential implementation, and actual extracted RPC handler. RPC types
and call numbers come from the generated header. Task/thread containers and
the reply delivery are test stand-ins; the task lock is a real pthread mutex.

The 23 checks cover clean/no-op queries, a real temporary ID change followed by
restoration, inherited taint, current conservative exec preservation, denied
or invalid operations leaving the optional output unchanged, error replies
with an invalid sentinel, and reference release. Forced task-lock contention
allows replacement, exit, or task removal while a query waits. The replacement
has different IDs and taint, and both returned values must come from it. The
existing setter/replacement mode also checks the optional taint snapshot.

The matched XNU host fixture compiles all ten actual credential adapters and
the actual errno converter against this generated header. Its 47 checks include
stored taint with equal IDs, a new query on each call, a child reading its own
transport fixture, and fatal unavailable/malformed replies. Changing the
fixture's reply does not implement or certify an exec-reset policy.

Negative controls are deliberate and separate from the implementation:

- Using the original XNU adapter from `ab20d1ad3435131caf9fbed11f4e4eb9105dd096`
  with the extended fixture fails six checks.
- Replacing the server's locked taint accessor with a current-ID comparison
  fails four query checks. That is a mutated control, not a whole old server.

A one-time comparison of generated headers against server base
`693a04a583c596f6f08d567ad2173615e8670981` found all 121 pre-existing call-number
definitions, 389 generated struct definitions, and 236 client function
declarations unchanged. Only the new call and its types/declarations are added.

## Qualification limits

The stored bit records known ID-change history. This change supplies no trusted
set-ID image policy and does not clear taint on exec. Equal IDs alone cannot
establish that the documented clean-exec reset is appropriate. Taint therefore
remains set across an exec that would qualify for clearing on Darwin until
authoritative exec provenance is implemented.

These are separate server and XNU branches based on `693a04a` and `ab20d1a`.
They require matched generated headers and a composed credential cohort,
including the legacy-writer closure and unconditional shared-queue refusal.
They do not activate the incomplete fork reservation handshake or complete
groups, filesystem authority, set-ID execution, or sudo replacement. Full
fresh-prefix guest tests must still cover the getter with real credential
changes, fork/exec, process replacement, and failure handling.

## Provenance

The public manual supplies the history-based API and no-error contract. The
implementation reuses Darling's stored bit, locking boundary, generated RPC
machinery and fatal getter behavior. No external implementation, restricted
Apple source, disassembly, or application-specific behavior was used. Tests
use local synthetic state and do not change native host credentials.

[issetugid]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/issetugid.2.html
