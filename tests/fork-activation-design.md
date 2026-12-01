# Fork credential activation: interrupted design checkpoint

Status: design only, saved for handoff on 2026-12-01. No RPC, runtime,
initial-registration, native credential or client implementation is added by
this checkpoint. The design below still needs review before implementation.
Fork inheritance is the target; paired-ID semantics and complete trusted exec
semantics remain separate work.

Server base examined: `9fc89f1b84ad749ee369609638bb19ab95eaef70`, tree
`d5d3f5ecf07aa60779490edc0d2606546bdddd3b`. This includes the published reader
cleanup and the memory-transfer fix. The exact server worktree used for the
audit was `darling-server-sudo-cohort`. Client paths were examined in
`darling-xnu-issetugid` at `f2d607ed426c6343187f21f05b7f2943ec5dcf4b`.
Loader/startup paths were inspected in the existing main-repository checkout
`darling-sudo-path-review`; pin the final matched main-repository base before
implementation.

## Existing foundation to reuse

`src/process-fork.cpp`, `Process::tryCaptureForkCredentials`, copies six IDs,
both Mach tokens, supplementary groups and stored sticky taint while Process
state is stable and the task credential lock has been acquired without waiting.
It returns `-EAGAIN` on contention. The snapshot retains the selected task and
parent Process; final task release is scheduled through `Thread::kernelAsync`
with the Process context retained. Creator removal/death does not invalidate
that immutable snapshot. See [fork-reservation.md](fork-reservation.md).

`src/fork-reservation.cpp` and
`internal-include/darlingserver/fork-reservation.hpp` provide an actual pipe
writer as a deliberately delegable, one-use authority. It is **not proof of
native parentage**. No proposed RPC may accept client-supplied IDs, groups,
taint, token words, or a parent PID as credential authority.

Successful `ForkReservation::consume` spends the authority permanently and
moves out the snapshot. Later construction failure must not rearm it.
Pre-consumption invalid-descriptor/PID/registered-recipient/unavailable-taint
rejections are currently nonterminal. Pending state is reclaimed on last-writer
HUP, including inherited, duplicated and queued SCM_RIGHTS references.
Completion state must survive separately from the moved snapshot.

## Concrete race: preparation alone is insufficient

A captured reservation does not establish the native fork boundary:

1. Thread A enters public fork; prepare captures IDs/groups A.
2. Thread B successfully changes an ID/group to B, then writes a shared-memory
   marker saying that transition completed.
3. Thread A calls `native_fork`; the host snapshots the newer memory marker.
4. The child consumes the earlier reservation and gets credentials A.

This can produce post-transition memory with pre-transition credentials.
Calling prepare the fork linearization point does not justify that mixture.
The current foundation has no barrier preventing it.

The proposed correction is a **short logical Process barrier** from successful
capture until the native fork operation has completed. All server-owned ID,
group and taint mutations must honor it. It must not be a native mutex held
across an RPC, task-lock wait or native fork, and it must not remain held merely
because child check-in has not completed.

Proposed ordering, still requiring implementation review:

- Prepare acquires the Process exclusion boundary, verifies a live current
  task, tries its task lock without suspension, captures state and publishes
  the logical barrier together. It cannot race an already admitted mutation.
- `Process::credentials` and the new supplementary-group setter check that
  barrier in the same admission boundary as their mutation. A contended setter
  waits outside native locks and retries; it must not expose an invented
  `EAGAIN` result through the public setter API.
- The normal client reports completion of the actual native fork immediately
  after parent-side psynch locks are released. The barrier is released before
  waiting for child registration. Native fork failure or last-writer HUP must
  also release it. A surviving child's check-in must be able to release it if
  its parent died before acknowledging the native fork.
- Multiple simultaneous preparers must be serialized at this boundary. Waiter
  broadcast, interruption, process death, and lost acknowledgements need an
  explicit state machine; no appropriate existing wait primitive has yet been
  selected and proven.

Two acknowledgement forms were considered, **neither chosen**: an append-only
private `fork_boundary` RPC authenticated to the issuing Process and matching
reservation FD; or a bounded control word written to the existing authority
pipe after native fork. The latter would add a pipe-control protocol and needs
separate validation. Neither would prove native parentage; intentional
delegation of the captured authority remains part of the accepted boundary.

The same capture/native-fork question also applies to other inherited mutable
state. An ID/group barrier alone must not be advertised as an atomic snapshot
of every Process/Mach field. Enumerate and cover those writers before claiming
complete fork activation.

## Smaller per-fork completion proposal

Root considered this direction promising; details remain unapproved.

An append-only `fork_prepare` RPC would return two descriptors using existing
`@fd` transport:

| Descriptor | Normal owner after native fork | Purpose |
|---|---|---|
| Existing authority pipe writer | Child only | Consume captured server-owned state once |
| New completion pipe reader | Parent only | Receive completion for this particular fork |

The server keeps the authority reader and completion writer. The parent closes
its authority copy after any required boundary acknowledgement. The child
closes the inherited completion reader during guarded-FD cleanup and preserves
only its own authority. This matters: if a waiting parent retained an authority
writer, child death before check-in would not produce last-writer HUP.

After successful child publication, the server writes a fixed-size status to
the completion pipe and closes it. Authority HUP before consumption completes
the parent wait as failed child initialization. The completion writer is
nonblocking and sends only one bounded status; parent disappearance must produce
ordinary cleanup, not a server crash. Pending snapshots and moved task ownership
must be released outside native locks.

This replaces the process-wide `_dtapeForkWaitSemaphore`, which can wake the
wrong forking thread, without inventing a numeric credential authority or
reusing a shared wakeup. Descriptor closure can handle failure/cancellation
without a separate cancel ticket. The mutation-barrier acknowledgement may
still require an additional RPC as described above.

Public-return decision still to review: after native fork has actually created
a child, a later child-initialization failure cannot honestly be returned as a
fork error promising no child was created. The child must terminate before
guest code if registration fails; the parent should preserve the native child
PID and allow normal wait/reaping. Distinguish that case from prepare/native
fork failure, which can return an ordinary failure before child creation.

## Exact client points

Under `darling/src/libsystem_kernel/emulation/`:

- `src/xnu_syscall/bsd/impl/process/fork.c`, `sys_fork`: prepare immediately
  before the psynch/native fork region, with no psynch bookkeeping locks held
  across a server RPC. Keep the existing `native_fork` host-libc path.
- `src/xnu_syscall/bsd/impl/psynch/psynch_inproc.c`: current pre/post functions
  save/restore masks around `ksyn_prefork`/postfork. An outer saved native mask
  must keep ordinary guest handlers out until child socket/registration/FD
  cleanup is complete. Preserve original real-time mask bits and usable
  internal RPC/S2C behavior; do not broaden psynch lock lifetimes.
- `src/common/guarded/table.c` and `include/common/guarded/table.h`:
  `guard_table_postfork_child` currently closes every close-on-fork entry.
  Add a preserve-one-authority form. A process-local fork gate must cover
  prepare reception, guard insertion and native fork so another concurrent
  fork cannot inherit an untracked authority. Check every guard insertion
  result; table exhaustion must close received descriptors.
- `include/linux_premigration/resources/dserver-rpc-defs.h`: receive currently
  uses flags zero on both recvmsg and socketcall paths. Add an opt-in generated
  receive mode using `MSG_CMSG_CLOEXEC` for private prepare descriptors. A
  sender's CLOEXEC flag is not transferred by SCM_RIGHTS; a later fcntl has an
  exec race. Preserve unrelated user-visible descriptor behavior.
- `src/xnu_syscall/bsd/impl/process/vfork.c` delegates to `sys_fork`;
  `posix_spawn.c` also calls `sys_fork`. Test both consumers without adding a
  second independent credential-inheritance path.
- Preserve the existing child reset order: psynch, shared-queue state, loader
  locks, guarded descriptors, other local tables, new RPC socket/lifetime
  endpoint, child check-in, thread handles and per-thread working directory.
  Close authority/completion FDs before guest handlers or user code run.

Loader `src/startup/mldr/elfcalls/native_fork.c` takes the socket-bitmap fork
lock, calls host libc fork and resets child host bookkeeping. Check the new
gate's order against these locks and cancellation/atfork behavior. Fatal child
registration cleanup must use a proven native termination path which closes
FDs; the exact path has not yet been audited.

## Registration and bootstrap: unresolved activation gate

`Call::callFromMessage` in `src/call.cpp` currently auto-registers an unknown
process for any managed call before full body validation. For old check-in it
reads `is_fork`, `parent_pid` and descriptor indices before the later generated
size check. It keys registration on the header namespace PID. The Process
constructor then reads `/proc` parent state and may override it with the
client-reported fork parent.

The new child check-in must bypass this path. It needs full message/descriptor
validation first, actual SCM message credentials, native-lifetime validation,
namespace identity validation and collision exclusion before consuming the
authority. No fallback to fresh root/default state or claimed parent is valid.
An append-only unmanaged-style RPC can reuse existing `Thread::kernelAsync`
dispatch before child Thread registration, but authenticated transport metadata
must be explicitly retained because the generated base Call currently stores
only the client header and reply address.

`Registry::registerIfAbsent` runs its factory under a native registry lock.
The new path cannot construct/inherit a task or perform final task release
under that lock. Proposed shape: claim native/namespace IDs and a server
generation under a short registry lock; consume atomically with collision
exclusion; construct/install outside the lock in kernel context; publish only
the complete Process/Thread, or remove the pending claim and fail terminally.
All registration routes must honor pending claims. Rollback and exact registry
API are still design work.

Native lifetime is not solved by trusting a namespace PID. A late
`pidfd_open(message_pid)` needs analysis of sender death/PID reuse. A transferred
and validated self-pidfd or kernel-attached pidfd was considered, but neither
was selected; supported-kernel requirements and validation still need review.
Do not mistake the existing arbitrary lifetime pipe for proof of sender identity.

The old initial-registration path cannot remain a bypass. There is one existing
trusted anchor to inspect: `src/darlingserver.cpp` already knows
`launchdGlobalPID` from its own fork/clone and holds a startup socketpair before
`Server::start`. It currently does not pass that birth identity into Server's
registration policy. Restricting bootstrap to that pinned launch is a possible
reuse of existing authority, **not an implemented or fully audited design**.
Known-process thread/exec check-ins still need their existing path. Audit native
ELF-to-Mach/binfmt re-entry and host launcher behavior before closing all unknown
registrations; do not silently retain a permissive exception.

## Other inherited state that cannot be read late

Current `Process::Process` inherits live parent vchroot descriptor/path, groups,
code-signing state/image, architecture, and task state. `notifyCheckin` later
copies live executable path/UUID and signals the old shared semaphore.
`dtape_task_create` calls `ipc_task_init` on the parent and initializes IDs from
the live parent. `dtape_task_inherit_dyld_info` separately reads dyld metadata.
Retaining an old task/Process does not freeze these mutable fields.

The new constructor must install captured IDs, groups and sticky taint before
publication, retain inherited audit/session fields, and derive child-specific
PID fields from validated registration. It must never call exec saved-ID
normalization for fork. Define an immutable capture/install form for existing
Process metadata and inherited Mach special/registered/exception ports, reusing
their existing reference-management helpers. Audit their write/admission locks
and relation to the short fork barrier before implementation. Broad imported
IPC changes are not yet justified by this checkpoint.

Stored taint inheritance is available. Trusted set-ID exec and clean-exec taint
reset are still incomplete and must remain explicitly separate.

## Tests to implement independently of the implementation

Host, using real production helpers/generated RPC transport where applicable:

1. Force the capture -> successful mutation -> marker -> native fork sequence.
   It must fail without the barrier. With the barrier, the mutation cannot
   report success before native fork; after boundary release it completes
   without waiting for child check-in. Cover IDs, groups and sticky taint.
2. Barrier contention, multiple waiters, native fork failure, discarded prepare
   reply, guard exhaustion, parent death before/after native fork, child death
   before consumption, and child consumption after parent registry removal.
   No native lock may span a wait or task release.
3. Two concurrent preparations/check-ins finishing in reverse order. Each
   parent completion observes only its own child. A child closes other calls'
   authority/completion FDs; queued SCM_RIGHTS retains the proper authority.
4. Actual transport flags: atomically CLOEXEC descriptors, malformed/truncated
   request/reply and descriptor indices, no leaks on every rejected path, and
   unchanged existing RPC numbers/layouts.
5. Registration collision, replay/delegation, forged parent/header identity,
   sender death/PID reuse, failure after terminal consume, failure before
   publish, and bootstrap-only initial registration. No incomplete child can
   be found through the normal registry.
6. Mutate/exec/remove the parent after capture; child receives the deliberately
   frozen metadata/ports/credential state or activation remains blocked. Test
   actual install code, not only a stand-in state tuple.

Guest CTests, through public APIs and bounded runners:

- Inherit distinct real/effective IDs, saved-ID restoration ability, explicit
  supplementary groups and taint after restoring equal IDs. Do not use pair-ID
  calls or infer their semantics.
- Immediate child GET and Mach audit/security trailers agree; child PID differs
  while inherited identity/session fields are preserved.
- Parent exit before delayed child startup; child exits before check-in;
  concurrent fork with reverse child order; signal-interrupted parent waits;
  no leftover authority after success, failure or later exec.
- Basic fork, vfork's existing adapter, and posix_spawn still operate; inherited
  special ports remain usable when the parent changes/destroys its copy.
- Independently observe native host IDs/groups before and after guest changes
  and fork. They remain unchanged; do not alter host credentials for tests.

Failure injection belongs in host fixtures, not permanent guest runtime probes.
No new tests from this list have been implemented or run.

## Public evidence and next step

Apple's public `issetugid(2)` documentation explicitly specifies inherited taint
on fork: <https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/issetugid.2.html>.
The existing XNU checkout's public manual `bsd/man/man2/fork.2` describes the
child copy and the no-child-on-failure return contract. No implementation was
copied from that documentation. Apple archive fork URLs and the Open Group
fork page were unavailable during this lookup; do not claim those pages were
successfully retrieved.

Linux descriptor/lifetime documentation consulted:
<https://man7.org/linux/man-pages/man7/unix.7.html>,
<https://man7.org/linux/man-pages/man7/pipe.7.html>,
<https://man7.org/linux/man-pages/man2/recvmsg.2.html>,
<https://man7.org/linux/man-pages/man2/pidfd_open.2.html>, and
<https://man7.org/linux/man-pages/man5/proc_pid_status.5.html>.
The mutation race is a reasoning result from the actual two-stage code path,
not a claimed macOS black-box observation.

Next: review the barrier/admission and registration/bootstrap decisions with
the parent agent, including the group-operation work in progress. Select and
prove lifetime pinning and completion/error semantics, pin matched bases, then
divide implementation into independently reviewable server state/registration,
generated transport/client lifecycle, and public guest qualification commits.
Do not enable fork activation while these gates remain unresolved.
