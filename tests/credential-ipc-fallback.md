# Ordinary Mach IPC during credential qualification

This branch declines shared-message-queue attachment for **every process from
server startup**. `Call::MachSqAttach::processCall` returns `-EOPNOTSUPP` and two
absent descriptors (`-1`, `-1`); it creates no objects or mappings. The former
allocation helper is removed. There is no application check, guest environment
requirement, runtime toggle, or build option that enables this path.

The wire call and reply layouts remain unchanged. This is a refusal of an
optional Darling transport capability, not a new error returned by the public
Mach message API. It builds on the [coherent token readers](credential-token-readers.md).

## Why attachment must be declined at startup

The existing fast path lets a guest write inline message content into its shared
Q region. A later server drain copies that content and selects sender tokens
from a generation history. Credential changes currently publish a new queue
generation after releasing the task credential lock, so another thread can
observe the new credentials before that publication.

Closing queues before a credential change and retaining their old tokens would
fix that ordering gap, but would not make their payload immutable. A guest can
still change a node after dropping privilege and before the server copies it.
Pairing that later content with retained old tokens is not a sound boundary.
The separate queue-locking experiment therefore is not part of this branch.

Declining attachment only after a credential change would leave previously
accepted queues and writable nodes in existence. Global startup refusal avoids
that state entirely. `dtape_task_create` initializes `sq_region` to null for
every task, including children and exec replacements. A source audit found the
attachment handler was the sole caller of `dtape_sq_attach`; removing that call
leaves no production path that installs a region in this configuration.

## Existing client fallback

The audited client is the fork's XNU revision
[`ac9f35ea22914a3584202dc331134c55651d81a8`][client]. Its
`darling/src/libsystem_kernel/emulation/src/xnu_syscall/mach/impl/mach_sq.c`
already handles attachment failure as follows:

1. `sq_attach` initializes both descriptors to `-1` and maps objects only when
   the attachment RPC succeeds. Missing mappings select `SQ_STATE_OFF`.
2. `mach_sq_prepare` does not retry once the state is off. `mach_sq_msg` returns
   false before accessing or sending the message when the queue is not ready.
3. `mach_msg_overwrite_trap` in `mach_traps.c` then uses
   `dserver_rpc_mach_msg_overwrite`, preserving its existing retry and error
   handling. No client edit or `DARLING_MACH_SERVER` setting is needed.
4. The fork-child reset preserves the off state. Exec starts a new runtime,
   whose attachment attempt receives the same global refusal.

The generated RPC client accepts a complete refusal reply with both descriptor
indices absent and no `SCM_RIGHTS`. It returns the server status with both output
descriptors set to `-1`. The server-side generated reply retains the existing
descriptor-ownership rules.

## Ordering and locks

This change acquires no task, region, or native Process lock. It does not put a
potentially suspending operation underneath a native lock.

With no attached region, all sends use the ordinary IPC path. That path copies
the inline message into server-owned storage before its coherent token read.
The token helper takes the same task lock as the credential operation. For the
same live task, a GET completed after a setter and a subsequently begun send
therefore cannot select an earlier queue generation; there is no lookup. In the
absence of another intervening credential change, that send reads the state
GET observed. Concurrent changes may select a later complete state under the
task lock. A send already copied and token-stamped before a change keeps its
private content and snapshot. The imported reader call-site lock audit remains
in `credential-token-readers.md`.

This addresses the writable inline-queue/token association. It does not claim
to complete all Mach IPC, out-of-line memory, fork, exec, groups, filesystem, or
credential authorization behavior.

## Host regressions

`tests/run-host.sh mach_sq_attach` and CTest `darlingserver_mach_sq_attach`
compile the actual handler extracted from `src/call.cpp`. Two independent
callers each repeat an attachment request. The 12 checks require one refusal
per request, both absent descriptors, and no region allocation or installation.
The surrounding classes and resource hooks are stand-ins; the test can also
compile the former handler at `d25c6fab8bd59e26dca0d9390c65cb9fad7aff9a`, which
fails 10 of the 12 refusal/resource checks.

`tests/run-rpc-reply-fd.sh` and CTest `darlingserver_rpc_reply_fd` reuse the
actual generated client and existing Linux socket-backed hooks. Added cases
send `EOPNOTSUPP`, `ENOMEM`, and `EEXIST` attachment replies without descriptors,
check the exact status and absent outputs, and then complete an ordinary Mach
RPC on the same socket. Descriptor counts remain unchanged. No environment
toggle selects a path. These are transport tests; the peer is a fixture, so
they do not execute a guest message or the client's complete queue state machine.

## Performance and remaining runtime gate

Formerly eligible small messages to the process's own ports now incur ordinary
RPC, server copy-in, and server scheduling. Attachment also avoids per-task
shared-memory mappings. No throughput or latency improvement is claimed, and
the performance cost has not yet been measured.

A matched full server/client build and a fresh prefix must test ordinary
message contents and trailers, replies, timeouts, port sets, cross-process
messages, fork/exec, and ordered credential GET-to-send cases without the client
environment toggle. Queue-mapping assertions and mapped-versus-ordinary
differential tests remain separate: this configuration cannot exercise a
mapped fast path and must not be reported as doing so. Re-enabling the
capability requires immutable payload/token association and its own review.
This branch alone does not qualify upstream sudo replacement.

## Provenance

The change uses the existing Darling capability reply, generated transport,
client fallback, and ordinary IPC implementation. No new Darwin behavior is
inferred from an application. Tests use local synthetic inputs; no external
implementation, restricted Apple source, or disassembly was used. No native
host credentials are changed.

[client]: https://github.com/burdettadam/darling-xnu/tree/ac9f35ea22914a3584202dc331134c55651d81a8
