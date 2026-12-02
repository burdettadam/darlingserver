# Current Process credential observation

The existing process-info adapters need the requested process's real,
effective and saved user/group IDs. Previously their credential fields were
filled from cached IDs of the querying process. `Process::credentialSnapshot`
now provides the six IDs and complete installed supplementary-group list from
the same current task selection. The internal `process_info` RPC carries that
snapshot to the existing `proc_info` and `sysctl(KERN_PROC_*)` adapters. It adds
no guest public function and no test-only runtime endpoint.

## Contract and authority

The field mappings follow the public
[proc_info.h declarations](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/proc_info.h)
and the public `kinfo_proc`, `pcred` and `ucred` declarations in
[sysctl.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/sysctl.h).
The public
[ucred.h declarations](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ucred.h)
identify the effective GID as the first credential-group entry. The
[sysctl manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/sysctl.3.html)
describes process-table queries and effective/real UID selection. These are
public contracts and headers; no Apple implementation is used here.

Saved IDs are copied from the authoritative task credential state. This change
does not infer or alter saved-ID transition rules. The Process group list is
copied without caller-side caching or a native-host credential substitution.
The public `kinfo_proc` representation puts the effective GID first, followed
by every installed group other than repetitions of that GID. If the full view
cannot fit its fixed public capacity, the query returns `EOVERFLOW`; it never
reports a truncated list as complete.

The RPC requires an authenticated live caller and resolves a target guest PID
in the same server registry used by the existing basic `TaskIs64Bit` route.
It exposes basic identity, grants no task port, and copies only to caller
memory through the existing checked copy operation. The public adapters keep
their native procfs reads and their access checks. Failure is propagated;
there is no fallback to the caller's IDs or to Linux UIDs/GIDs.

The request's optional expected eternal identity binds follow-up observations
to the same registered Process. Short BSD info, full BSD info, combined
task/BSD info, and sysctl records check this identity across their metadata
reads. This rejects a replacement registry entry for a reused numeric PID.

## Lock and lifetime order

1. Hold the Process shared lock to select its current task, group list,
   architecture and native lifetime descriptor. Reject a dead Process, a
   missing task/lifetime source, or an oversized group list.
2. Check the existing lifetime descriptor with a zero-time poll. Readable or
   hung-up descriptors are terminal under the same rule used by
   `Server::monitorProcess`. This catches a native exit whose monitor event
   has not yet set `Process::_dead`. No descriptor data is read or consumed.
3. Retain the selected task and try its credential lock without suspending.
   With both locks held, copy all six IDs and the entire Process group list.
   Recheck lifetime readiness before publishing the local snapshot.
4. If the task lock is busy, release the native Process lock before waiting on
   the retained task. That wait is only a readiness hint: reselect the current
   Process task on the next iteration. A retired task is never returned as the
   current snapshot.
5. Release retained task references after the native Process lock has gone
   out of scope. Output changes only after a complete successful snapshot.

The lifetime descriptor is either a pidfd or the existing old-kernel lifetime
pipe. Managed exec retains the lifetime-pipe writer. Its separate exec
checkout pipe is not polled here. The Linux
[pidfd manual](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)
documents exit readiness. The new read-only check follows the server's
existing lifetime policy; it does not mutate process death or exec handling.

## Host controls

`tests/run-process-info.sh` compiles the actual snapshot and RPC method bodies
with the production task-credential implementation and controlled native task
objects. It checks distinct target IDs, empty/full/overflow groups, output
preservation on errors, registry identity, caller-memory errors, task
replacement under contention, concurrent task/group replacement, and balanced
task references. Real pidfds and pipes cover pending exit notification,
terminal readability/hangup, successful exec retaining the lifetime writer,
and failed exec leaving it open. The CTest name is
`darlingserver_process_info`.

The matching XNU `darling/tests/process-info/run-host.sh` compiles the actual
short/full/combined process-info and sysctl adapter bodies. Its controlled
targets have different caller and target credentials, distinct real/effective/
saved IDs, and changes between native reads. The CTest name is
`xnu_process_info_credentials`. The adapter test can be given a directory
containing original `proc_info.c` and `sysctl_proc.c` files as its second
argument; that is a negative control, not an alternate runtime path.

Local validation for this component:

- 39 server snapshot/RPC/lifetime checks passed, including concurrent real
  credential writes and independent group-list updates.
- 24 current adapter checks passed. Against the original adapter files, 21 of
  23 applicable checks failed; the original null-output path is not invoked by
  the host negative control.
- Both controls passed AddressSanitizer and UndefinedBehaviorSanitizer with
  `ASAN_OPTIONS=detect_leaks=0`. LeakSanitizer is unavailable under this
  executor's tracing environment; leak checking is not claimed.
- CMake built the registered observer test plus the existing process/task
  credential and RPC-reply controls with GCC. Eleven selected CTest entries
  passed, including supplementary groups, taint, token readers, guest UID and
  the legacy UID/GID route.

## Qualification boundary

These are host controls. They do not qualify a real Darling managed fork/exec
credential transition or complete the milestone-2 guest boundary witness.
The guest public record layouts and end-to-end runtime paths still require a
matching XNU/darlingserver integration build and guest CI.

Guest credential IDs and groups are one coherent current-task snapshot.
Unrelated native procfs fields are still collected by the existing separate
reads; this is not one atomic snapshot of every native and guest field across
exec. The old-kernel lifetime pipe also follows the existing descriptor
ownership policy: a just-forked child can briefly retain a parent writer until
postfork guard cleanup. It is not an independent native process-generation
pin. The modern-kernel Root target uses pidfds, and the readiness controls
cover that target directly. No ownership, exec credential transition, prefix
lifecycle or account-authority behavior is activated by this observer change.
