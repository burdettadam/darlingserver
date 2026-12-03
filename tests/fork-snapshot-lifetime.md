# Prepared release for fork snapshots

`Process::tryCaptureForkCredentials` prepares its retained-task release before
taking that reference. Later allocation failure and snapshot destruction can
transfer cleanup without allocating another callback or general kernel worker.
The exact selected task and its Process context remain owned until that release
job executes in kernel context.

## Selection, preparation and failure ownership

The existing snapshot point is unchanged. The Process read lock freezes the
selected task and supplementary groups. A nonblocking credential-lock attempt
copies the six IDs, both tokens and sticky taint in one task-lock epoch. Busy
task and already-dead Process refusals retain their existing behavior.

After the locked copy, the task lock is released while the Process selection
lock remains held. The method prepares a cleanup job capturing that exact task
pointer and a shared parent owner. This can allocate or report unavailable
cleanup before a native reference is taken. The method then retains the task
and releases the Process lock.

The shared task owner uses a move-only, `noexcept` deleter holding the prepared
job. Its only operation is posting that job. The public C++
[shared-pointer constructor contract](https://eel.is/c++draft/util.smartptr.shared.const)
requires a nonthrowing deleter and invokes it when shared ownership construction
fails. That includes failure to allocate the shared control block. A failure
while constructing the immutable snapshot similarly destroys the local shared
task owner and posts its prepared release. Normal final destruction follows the
same path.

Preparation failure leaves no extra native task reference. A later failure
keeps one retained reference and the parent context in the queued job until
kernel-context release executes. The job releases only the snapshot's reference;
other native retainers remain independent. No failed capture publishes a
snapshot, and unwinding releases both selection and credential locks.

This change uses the existing narrow cleanup service for one reference release.
It adds no new worker policy, guest RPC, credential rule, native fork guarantee
or deferred callback that waits on another cleanup job.

## Evidence

The existing `fork_snapshot` driver and `darlingserver_fork_snapshot` CTest
compile the production `src/process-fork.cpp`, task credential copy and task
credential mutation implementations. Task containers, locks, native reference
accounting and the kernel dispatch service are explicit host stand-ins. Prepared
posting uses bounded fixture storage; the production prepared dispatcher is
covered separately by the cleanup and async lifetime units.

All twelve previous checks remain. They cover nonblocking contention, lock
release, complete IDs/tokens/groups capture, a real setter advancing ID/taint
immediately after unlock, same-epoch taint, parent task replacement, dead-parent
refusal, and retention of the parent context through queued release.

Five new checks cover:

- Unavailable prepared cleanup refuses capture before native retention.
- Successive persistent C++ allocation refusals, including failure after native
  retention. The current fixture exercises six distinct allocation points,
  three after retention. Denial remains active through queued release; each
  case restores the original reference count, releases both locks and succeeds
  on retry.
- Final snapshot destruction with every C++ allocation denied, plus an
  independent native retain that must survive the snapshot's release.
- Predecessor and replacement snapshots retiring in either order after parent
  death. Each cleanup releases its own selected task, while the remaining
  snapshot retains the parent context.

The same fixture builds against the exact prior production server
`b8384ae6cbc60706966b5862264fa66e253b8901`. Current code passes **17/17**; that
baseline passes the original twelve and fails the five additions. The new
cleanup-readiness rule is identified separately from the four allocation and
ownership controls. Three historical final-destruction cases reach the child
fixture's terminate handler, recorded as exit 73. The historical allocation
sweep also detects lost release ownership under persistent denial. These are
behavioral observations, not a missing-new-API compilation failure.

The standalone snapshot, reservation and completion drivers pass under
ASan/UBSan with leak scanning disabled. Their three actual CMake targets build
and pass **3/3 CTests**. The complete `process-fork.cpp` also passes a bounded
GCC C++17 syntax check using the production headers and generated RPC/RT-signal
headers. The existing GCC ignored-attribute exception is retained; no new
warning exclusion is needed. Exact source and log hashes are recorded in
[fork-snapshot-lifetime-baseline.json](fork-snapshot-lifetime-baseline.json).

```sh
ASAN_OPTIONS=detect_leaks=0 tests/run-host.sh fork_snapshot
ASAN_OPTIONS=detect_leaks=0 tests/run-host.sh fork_reservation
ASAN_OPTIONS=detect_leaks=0 tests/run-host.sh fork_completion
```

## Limits and remaining work

These controls do not run a full server or validate real XNU disposal, actual
native fork/exec delivery, native allocator failure or package installation.
The fixture's extra task retain checks reference independence; it does not
establish all real Process/native callback lifetime behavior.

The subsequent [ordinary primary-release unit](ordinary-lifetime-ownership.md)
adds prepared ownership for normal Thread and Process reference/semaphore release.
Ordinary active-call wakes remain separate. Process-owned Mach-port channel destruction still submits general
async work, and process event delivery can allocate event storage. Those
channel and NOTE_EXIT boundaries remain separate; this unit changes neither
their ordering nor the held libkqueue work.

Provenance: this unit follows the existing repository Process preparation,
prepared cleanup and snapshot interfaces, plus the public C++ shared-pointer
contract above. No external implementation, restricted Apple material,
disassembly, new dependency or new platform quirk was used.
