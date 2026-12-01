# Read-only legacy credential RPC

The old private `uidgid` RPC directly called the internal collapsed-ID writer.
Unlike the typed process operations, it checked neither guest privilege nor
saved-ID restoration rules. Keeping that route writable would allow a client
to regain guest root after a permanent drop through the checked API.

The server now accepts only `new_uid == -1 && new_gid == -1` as a read-only
query. It returns the effective UID/GID from `Process::credentials(GET)`, which
retains the selected task, serializes with exec replacement and checks process
liveness. The signed 32-bit legacy reply preserves unsigned ID bit patterns.
The request does not collapse real/effective/saved IDs or change tokens.

Every other tuple returns the existing negative Linux RPC error
`-EOPNOTSUPP`, including a privileged caller, an unchanged effective ID, a
single `-1` operand and high unsigned IDs. Error outputs are `-1` sentinels and
must be ignored. A missing thread or process, or a failed query's process
liveness check, returns `-ESRCH`. No request can select the internal legacy
writer. The wire layout and RPC number are unchanged.

## Caller audit and client pairing

The original component audit used the fork's typed-client XNU revision
`ac9f35ea22914a3584202dc331134c55651d81a8`, Libc revision
`9f761b94f48513692bb0dd7c30b948ceb7bd6843`, main Darling revision
`41436185eced37b0de1ddc1adf2fc392db05d9c2`, and that main revision's libpthread
pin `f0ec3a35342741bfb32d308ebc3e943ba9af0c52`.

- Public UID/GID getters and the four single-ID setters use the typed RPC.
  The only remaining XNU client writer was `__setuidgid`, called only by
  `sys_settid`. Legacy numeric ioctl declarations are not live callers.
- `pthread_setugid_np` is a libsyscall alias for `__settid`, recorded in
  `libsyscall/Platforms/syscall.map` and `gen/bsdsyscalls/___settid.S`.
  The pinned libpthread tree has no `ugid`, `settid` or UID/GID setter callers;
  Libc declares the public API but provides no alternate implementation.
- The loader uses `checkin`/`explicit_checkin`; launcher identity changes use
  native Linux ID calls. Neither needs a legacy mutation exemption.
- At that component checkpoint, the server's other production calls of
  `dtape_task_uidgid` were read-only: `SetSystemConfig`, `SetPlatformIdentity`
  and `Process::guestUID` passed two `-1` operands. The RPC closure left that
  internal helper and its preparation tests intact.

That internal-reader list is superseded in composed server
`f49bb60910dc7661624235d4ab63b33e69efdc7d`. The separate
[identity-reader repair](credential-identity-readers.md) routes those consumers
through the checked Process credential path. A source audit of `src/` and
`duct-tape/src/` finds no remaining production call to `dtape_task_uidgid`; only
its definition remains there. Host fixtures still call the helper directly.
`Call::Uidgid::processCall` continues to reject every mutation tuple and does
not select that helper, even for a privileged caller.

The pending token-activation fixture therefore exercises an internal legacy
writer, not an open guest RPC write route. Its expectations and the preserved
preparation fixtures encode opposing token policies, as detailed in
[the activation contract audit](task-credentials.md#current-token-activation-contract).
This source finding does not turn the failed activation assertions into passes
or qualify transport, registration authority, or the complete runtime.

The companion XNU branch must explicitly reject **all** `sys_settid` arguments
and remove `__setuidgid`. Otherwise `sys_settid(-1, -1)` would still treat a
successful legacy query as a successful identity change. The client uses the
existing Linux-to-Darwin errno conversion; the current UNIX03 table converts
Linux `EOPNOTSUPP` to Darwin `EOPNOTSUPP` (102). The syscall shim returns its
negative value; libsyscall's `cerror_nocancel` returns `-1` and sets `errno` for
the public API. This unsupported result is a Darling limitation, not a
claimed Darwin error rule for valid thread-identity requests.

Apple's public [pthread_setugid_np manual][thread-identity], also present in
the imported `bsd/man/man2/pthread_setugid_np.2`, describes a **per-thread**
credential override, group handling and reversion to process credentials.
A process-wide collapsed tuple cannot implement that contract. This change
does not invent process-wide semantics for the thread API.

## Regression and remaining scope

Run `tests/run-host.sh legacy_uidgid`, or CTest
`darlingserver_legacy_uidgid`. It reuses the existing Process credential test
fixture and compiles the actual `Call::Uidgid::processCall`,
`Process::credentials` and task credential implementation. It checks rejected
root restoration, partial and high-ID writes, privileged and effective-no-op
writes, unchanged six-ID/token state, read-only effective-pair replies, ID bit
patterns, liveness and reference cleanup. The same fixture's
`darlingserver_process_credentials` test continues to force exec replacement,
exit and task removal while an operation waits.

These host tests replace server/thread plumbing and the task lock with a
pthread fixture. They do not qualify generated wire transport, microthread
scheduling, guest startup, thread overrides, or complete sudo behavior. No
native host credentials change. The fork-only credential cohort still needs
its remaining token, fork, supplementary-group, trusted exec and filesystem
work, a matched full build and the guest contract suite before activation.

[thread-identity]: https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/pthread_setugid_np.2
