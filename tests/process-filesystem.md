# Process-owned development filesystem operations

This unit joins an actual `Process`'s task credentials to the existing retained
filesystem component. It is an internal operation API. Legacy startup does
not attach it. The [selected startup join](startup-process-filesystem.md) can
bind the parent's retained initial native child to the Server-owned immutable
context through the existing check-in handler. No RPC accepts its handles, and
`FilesystemAuthority::productionActivationStatus()` still returns
`EOPNOTSUPP`.

## Retained state and selection

An explicit attachment supplies an already constructed `PathContext`, a guest
creation mask and development table limits. The context supplies its own exact
authority; a separate native descriptor, pathname, UID or metadata view cannot
substitute another volume. Preparation checks its retained root and cwd before
the Process lock is taken. An existing attachment is never replaced implicitly.

The Process owns a retained cwd, a low-nine-bit guest mask, a bounded table of
managed references and bounded registered-thread cwd overrides. Handles contain
Process identity, an attachment epoch and a monotonically consumed serial.
Their numbers have no connection to Linux FDs, guest descriptors or
`RLIMIT_NOFILE`. The default development bounds are 256 table entries and 64
thread overrides. Smaller explicit bounds support focused controls. Exhausted
serials and attachment epochs refuse without wraparound.

An operation selects its exact registered Thread, attached context, current
task, groups, mask and requested table entry together. Process map membership
alone is insufficient: a retained Thread may already have completed
`notifyDead()` while its weak Process map entry remains. Selection therefore
uses the existing deferred-lock/`std::lock` pattern to acquire the Process and
Thread locks together. It checks Thread death, release submission and native
disposal under the Thread lock. It never blocks on a second native lock while
keeping the first. The task credential lock is try-only inside that pair. If
it is busy, the task stays retained, both native locks are released, and the
whole selection is retried after the task becomes available.

The selected real/effective IDs and supplementary groups come from the actual
current task and Process fields. Saved IDs are not used as filesystem access
identities. Any group-vector allocation happens after all three locks are
released. Resolver traversal, native handle capture, data operations and volume
locking also occur outside the native locks. Exact registered Thread ownership
does not establish separate native caller-thread authentication; the host
adapter does not claim that evidence.

## Operations and ownership

The development methods provide regular-file open, exclusive regular-file
creation, retained-directory selection, process cwd and explicit thread cwd
selection, status, explicit-offset read/write, duplicate and close. Pathname
consumers also provide status with explicit final-symlink policy, literal
readlink, real-ID access checks, chmod/chown/truncate, mkdir, symlink, link,
rename and removal. Retained handles provide chmod/chown/truncate. They reuse
`PathResolver`, `PathContext` and `FilesystemAuthority`. They neither construct
guest ownership from native stat nor recreate a separate permissions engine.
Current guest credentials and an explicitly supplied development mask reach the
shared authority on each operation. The selected startup context has no guest
creation-mask import and refuses umask and creation entry points. Existing
content revision, set-ID clearing, read-only and
poison-withdrawal behavior remain authoritative.

Absolute paths ignore a supplied relative-directory handle. Relative paths
require a handle from the same Process attachment, and the resolver checks
whether its retained object is a directory. A cwd or directory handle follows
its retained object through a managed rename. Failed directory selection leaves
the previous context intact. Per-thread overrides are keyed by exact registered
identity and weak ownership. They supply no inferred macOS fork/exec rule.
Expired override slots can be replaced; their retained context is retired after
unlocking.

Link and rename select both directory anchors in one admission together with
the same task credentials, groups and cwd. Each absolute operand independently
ignores its directory argument. An invalid relative anchor refuses before
namespace work; two separately sampled Process operations are never combined.
Once admitted, the resolver and authority may finish a namespace or metadata
mutation after another caller closes an anchor or begins exec checkout. These
methods return the authority's actual result, without reporting a late Process
publication refusal as if it had undone an already committed mutation. Fresh
operations still enforce the current lifecycle state.

Mkdir and symlink create namespace entries without reserving Process handle
slots. They use the existing explicit metadata, mask and literal-symlink policy.
Pathname truncate reopens the selected object with a current writable grant;
retained truncate uses the writable grant already admitted to that handle.
Both route through the authority's existing serialized content mutation and
revision accounting. Neither alters shared or independent open-description
offsets or status flags. Unsupported mode/symlink cases keep the lower layer's
explicit refusal; these internal methods do not define a new Darwin syscall ABI.

An open/create reserves a preallocated table slot before filesystem work. Thus
table exhaustion cannot create a new native name. Reservation serials are
consumed even if the operation later fails. Successful handle or cwd publication
rechecks the exact attachment, Thread lifetime and managed checkout sequence
under the paired Process/Thread locks, keeping the Thread lock through the
publication itself. A failed completion frees its reservation and preserves
the caller's output. A namespace mutation already committed by the authority
is not undone merely because a later Process publication is refused; this unit
does not claim a cross-component transaction.

Copies of the retained data grant support an in-flight operation and duplicate
entries. Closing one entry makes new lookups of that handle fail while a prior
selection and another duplicate remain usable. Duplicate starts with its own
clear close-on-exec flag. The subsequent [regular-file description unit](open-file-description.md)
adds a shared cursor, append status, checked seeks and counted transfers to
regular entries, with independent per-entry flags. These remain internal
descriptor-ownership rules: guest descriptor-number allocation and `dup2`
remain separate from the prepared lifecycle described below.

Reference, context, task and native descriptor retirement takes place after the
native locks have been released. Detach refuses while handles or selected
operations remain, then retires the entire session outside the Process lock.
Startup-bound state cannot be detached through the development API.
Process death withdraws its attachment under the Process lock and retires the
reference afterward; a previously admitted operation retains its own session.
Poisoning the underlying authority withdraws fresh and captured operations alike.

## Prepared fork and successful exec lifecycle

`tryCaptureForkCredentials` now copies an explicit development attachment under
its existing Process lock, before taking the nonblocking task-credential
snapshot. Its cwd, mask, handle table, descriptor flags and selected credentials
therefore have one coherent capture point. It copies table entries while sharing
the existing open descriptions, their cursors and status flags. Later parent
changes do not resample the child's cwd, mask or descriptor flags. Pending slot
publication returns `EAGAIN`. A caller-bound development snapshot uses the
registered calling thread's working directory, falling back to the process
directory. This follows [XNU fdt_fork](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_descrip.c#L851-L859).
No parent thread overrides are installed in the child. Capture holds the
paired Process and Thread locks through the credential snapshot. Without
a caller, any live override still makes the directory ambiguous and
returns EOPNOTSUPP. Thread registration alone cannot prove native parentage.
It also refuses a selected startup attachment: this reservation is not joined
to the actual native fork protocol and cannot establish that origin's child
inheritance.

The reservation's private completion owns the captured table until the consumed
child PID installs it once. Installation prepares a new table and returned handle
list before locking the child, then assigns that child's Process identity and
new attachment epoch. Serials preserve correspondence with the captured entries.
Allocation failure, an occupied or dead child and attachment exhaustion leave
output unchanged and cancel that completion. A foreign PID cannot consume the
install step. An attached snapshot prevents an early successful completion;
ordinary snapshots without an attachment retain their prior behavior. Full
credential installation and authenticated native child registration remain the
caller's separate prerequisites, and this helper activates neither.

Development entry points continue to refuse pending checkout and active
replacement. Failed or acknowledged-cancelled exec preserves the table and cwd.
Only the exact ready `completeExecReplacement` moves close-on-exec and reserved
entries into preallocated retirement storage, alongside the existing saved-ID
completion. It also retires predecessor thread cwd overrides while retaining the
process cwd, root, mask and surviving open descriptions. Storage allocation takes
place outside native locks and failure leaves the attempt available for retry;
completion revalidates its identity after preparation and credential contention.
All retired references are destroyed after the native locks are released.

A delayed publication refuses after any intervening checkout, including a
cancelled one. Already admitted operations retain their own grants; this is not
a guarantee that an arbitrary native operation can cross an exec boundary.
Native callback/Thread teardown, fork-boundary admission and runtime integration
remain unqualified. Selected startup binds only its retained initial child;
legacy startup and public file syscalls do not select this state. Native
descriptors, fileports and shared mappings remain separate.

Full activation needs authenticated request admission, the selected protected
backing generation, exact native fork and exec boundaries, all descriptor
import/export/dup/close routes, shared writable mappings and coherent teardown.
The ordinary native owner can still rewrite its development files and records.
Retaining an object is not native protection.

## Controls

`tests/run-process-filesystem.sh` compiles the actual
`src/process-filesystem.cpp` and `src/filesystem-process-state.cpp`, the actual
task credential implementation, and the actual path/authority/record layers.
It also links `process-fork.cpp` and `fork-reservation.cpp` and compiles the
unchanged production exec completion/cancellation bodies extracted by the shared
`process-filesystem-lifecycle-inc.sh` helper.
The small Process and Thread containers stand in for native task registration
and scheduling; they reuse the production method declarations. The real
credential mutex is exercised under contention. The separate production-header
translation-unit check complements these host adapters; neither is a linked
server or guest result.

The driver imports the enclosing root's existing publication fixture and calls
its actual image publisher. Its retained typed read-only result is used by
Process open and refused write/create controls. Both Export and IdentityOnly
profiles use actual native `name_to_handle_at` results. The wrapper forwards
every request and observes lock scope; it never supplies a successful key.

Controls exercise current task and group reselection, retained cwd and managed
rename, registered-thread replacement/death/release/disposal, delayed open and
cwd publication, absolute-path and dirfd rules, explicit ownership/mask,
actual byte writes and revision/set-ID accounting, handle/override capacity,
serial/epoch exhaustion, foreign/stale/closed handles, in-flight references,
descriptor flags, genuine allocation refusal and authority poison withdrawal.
They also count native descriptors before and after, and detect allocation
while the task credential lock is held, native identity calls under native
locks, locked task waits and locked native-resource retirement.

The pathname controls cover real/effective credential choice, explicit final
symlink handling, separate source and destination anchors, metadata changes
through retained grants, full-table namespace creation and all read-only
mutation refusals. A deterministic gate after real task selection closes both
anchors and changes the current task/exec state before rename resumes. The
admitted rename must finish with its original coherent snapshot while fresh
operations observe the new state. Truncate checks cover real bytes, revisions,
set-ID clearing and unchanged shared/independent cursors.

The CMake target is `dserver_process_filesystem_test`; CTest registers it as
`darlingserver_process_filesystem`. It runs the same actual publisher wrapper.
The standalone sanitizer selection is `PROCESS_FILESYSTEM_SANITIZE=1`.

The actual publisher is a required test dependency. An enclosing Darling source
checkout supplies the default. For a standalone darlingserver checkout, set the
CMake cache path `DSERVER_IMAGE_PUBLISHER_ROOT` to a complete Darling source tree;
the standalone driver accepts the same environment variable. The Python wrapper
also accepts `--publisher-root`. It checks the fixture, publisher and declaration
producer before running the consumer, and fails with a named `BLOCKED` dependency
diagnostic when they are missing. It does not turn an unavailable publisher into
a successful skip. Wrapper execution uses Python's isolated mode and disables
bytecode writes.

## ExecStartup retained submission controls

`execStartup` retains its exact phase work when submission refuses. The refused
caller and accepted callback use the same Process/Thread-locked checker for the
selected attempt, startup, preservation plan, confirmation, descriptor sample,
capture, image, supervisor observation and lifetime owners. The accepted checker
still reads recipient cancellation after its identity checks. A current refused
selection keeps the submission compatibility exception. The existing callback
exception translations and final publication transaction are unchanged.

`tests/run-process-exec-startup.sh` compiles the entire method and its native
status, root and environment helpers without editing their bodies. It reuses
the shared Process/Thread models and actual BlockingSubmission/domain objects.
The existing `RetainedImageMemoryFixture` class is extracted unchanged from
`exec_admission_test.cpp`; its own-process memory owner models an already
completed replacement. Real readonly memfds, descriptor duplication, metadata
inspection, object matching, and a bounded native supervisor observation are
used. The admission gate is explicitly modeled, and the final credential gate
always returns `EOPNOTSUPP`. No protected startup identity, executable grant or
successful credential/descriptor publication is constructed. A temporary plan
may be built by the actual worker and is retired without publication. Its
controlled supervisor rows are not evidence of the process's native slots.

The controls cover refused owner/descriptor retention, exact phase identity
checks, unchanged outputs, cancellation ordering, native error precedence,
Bind/attempt domain independence, and unchanged exception behavior. Descriptor
closure is observed outside native Process/Thread locks. Production startup
admission, native exec/capture and final publication remain explicitly
**UNREACHED**. Source review separately preserves the existing plan comparator
and the unchanged publication suffix; no positive authority seam is added.

The full Process runner includes this companion. Set
`PROCESS_FILESYSTEM_EXEC_STARTUP_ONLY=1` for the focused selection and
`PROCESS_FILESYSTEM_EXEC_STARTUP_SOURCE` for an immutable comparison body.
CMake builds `dserver_process_exec_startup_test`; CTest registers
`darlingserver_process_exec_startup`. Provenance: existing project contracts and
source, with AI-assisted implementation; no restricted material was used.

## Loader-path retained submission controls

`readonlyFilesystemMldrPath` uses the retained submission outcome to recheck
its selected operation and exact native image owner when the domain refuses
the callback. The accepted callback and refused caller share one stateless
checker under the same Process/Thread locks. Accepted callbacks still observe
cancellation after the authoritative checks, including when those checks
already fail. Refusal performs no destination write and releases retained
owners after unlocking. A current selection, including cancellation alone,
keeps the compatibility exception; the untouched result initializer cannot
become a successful delivery. Allocation, origin/stack and callback failures
that throw before returning an outcome keep their existing exception surface.
These rules add no guest errno or production domain seal.

The ordinary `run-process-filesystem.sh` runner also includes a
handle-independent loader companion after the unchanged Export/IdentityOnly
Process controls. `PROCESS_FILESYSTEM_LOADER_DELIVERY_ONLY=1` selects just this
companion. CMake builds `dserver_process_loader_delivery_test` and registers
`darlingserver_process_loader_delivery`. Its extraction step requires exactly
one current loader-method boundary and one cancellation mask from
`process-readonly-filesystem.cpp`; the entire actual method is compiled without
a private implementation copy. Both source and extractor are build dependencies.

The companion reuses the existing Process declarations, real ProcessOperation,
the shared v42 Thread/BlockingSubmission adapter, and real RetainedImageMemory
delivery to the fixture's own unchanged native address space. Its three
Process functions for initial readonly selection, initial exec admission and
readonly publication status are explicitly **models**. They supply operation
Thread/domain/image identities and chosen status results without manufacturing
a selected startup identity, namespace grant or credential transition. The
adapter runs accepted work synchronously; it does not model microthread origin
validation, registration, wakeup or discarded-stack scheduling. Those remain
covered by the separate blocking-offload controls and actual Server tests.

Controls preserve invalid-path and capacity validation, full and truncated
paths, exactly one NUL, the largest valid path, actual positive short writes,
real unmapped first/suffix faults, and separately labeled injected error/zero
native transfers. Each status-change control mutates the model strictly after
both initial admission checks. Accepted status/owner/cancellation ordering is
checked separately from sealed-domain refusal. Refused controls drop external
Process, Thread, image and domain owners and observe the original moved path
allocation and retained operation owners during the locked recheck. They then
verify zero callback/native-write activity and final unlocked retirement, both
when returning an established status and when throwing for a current selection.
Modeled pre-outcome and callback exceptions must propagate unchanged.

Before/after comparisons compile these same controls against the old and new
extracted consumer bodies. An old-body/new-control composition is not an
unchanged historical test run. Sealed refusal is directly exercised here;
constructed Exhausted-outcome conversion and real Thread origin failures remain
core-layer controls. No test here saturates the domain activity counter. Modeled dead/stale/wrong-stage status returns demonstrate handling
only after a refused outcome exists; they do not prove every real dead origin
reaches that outcome. These component results do not qualify selected guest
startup, native memory permissions, unmodified sudo or production activation.

## Contract and provenance

The selected directory increment reuses this table and paired publication
helpers. Its focused controls separately establish effective directory read
admission, current search permission for retained cwd changes, root and nested
canonical-path bounds, alias retirement and old regular status compatibility
with a new NONBLOCK bit. Directory retirement controls attach only actual
inert-writer/description owners to a development entry; they do not supply a
startup identity or initial-image owner. Successful selected transport and
public directory operations still require the hosted guest profile. The old
Process controls and their admission refusals remain unchanged.

The separately negotiated enumeration increment derives only immediate
children and rooted dot entries from the same immutable snapshot. Focused
authority controls compare every reported kind and identity with stat, preserve
hard-link identity, check bounded positions and reject mutable or unreported
authorities. Legacy/wide record controls check field offsets, alignment,
terminators, zero padding and overflow before output. Selected-volume metadata
reports the logical filesystem identity and distinct object count. Unavailable
allocation geometry and free capacity remain absent on its typed wire rather
than being taken from the native backing filesystem. The counted directory
worker and its shared cursor are controlled separately by the
[open-description fixture](open-file-description.md).

## PrepareExec retained refusal companion

`PROCESS_FILESYSTEM_PREPARE_EXEC_ONLY=1 tests/run-process-filesystem.sh` builds
and runs only the focused PrepareExec companion. The ordinary full runner adds
it after its existing controls without rerunning them. CMake builds
`dserver_process_prepare_exec_test`; CTest registers
`darlingserver_process_prepare_exec` with a fresh private directory and a
35-second timeout. Output is one bounded line per control.

The extractor compiles the entire actual `readonlyFilesystemPrepareExec`
method, its cancellation mask and descriptor helper unchanged. The existing
`_nativeWorkStatus` extractor and v42 retained-submission adapter are reused.
The two Process selection/publication-status methods are **models**; the
resolver, development authority, operation credentials and retained
Process/Thread/domain owners are real components. No startup identity,
immutable-generation authority or privileged native transition is supplied.

Controls cover sealed current and cancellation-only refusal, modeled
dead/stale/wrong-stage status after initial admission, moved path and credential
retention through the locked recheck, final unlocked owner release, untouched
caller FD/size and prior preparation, real resolver `ENOENT`, and the real
development authority's executable-preparation refusal. Accepted cancellation
and native-error precedence, existing callback exception translation and
pre-outcome exception propagation remain separate controls. Sealing is local
to the component fixture; no production domain is sealed and no activity
counter is saturated.

**Not dynamically reached:** successful immutable executable preparation,
post-completion success checks, descriptor replacement and final PreparedExec
publication. The development authority deliberately refuses that path. Its
unchanged production tail can be checked against the retained source; source
equality is not successful publication evidence. Hosted ordinary/inverse
profiles remain integration regression unless their evidence explicitly
identifies a successful PrepareExec operation.

For before/after source binding, `PROCESS_FILESYSTEM_PREPARE_EXEC_SOURCE` can
select an immutable old source file for this companion's extraction only.
All other sources and controls remain the candidate's. Record their hashes
before and after each run, including failed attempts; label this an
**old-body/new-controls composition**, never an unchanged historical suite.

## Initial-capture retained refusal companion

`PROCESS_FILESYSTEM_INITIAL_CAPTURE_ONLY=1 tests/run-process-filesystem.sh`
builds and runs only the initial-capture companion. The full runner includes
it once after the other companions. CMake builds
`dserver_process_initial_capture_test`; CTest registers
`darlingserver_process_initial_capture` with a 35-second timeout.

The extractor compiles the exact `CaptureWork`, status checker, submission and
enclosing exception handlers from `_attachStartupFilesystem`. It uses the
unchanged shared Thread submission adapter and actual `_nativeWorkStatus`.
The admission/Thread results, native capture outcomes and candidate-to-channel
ownership edge are **models**. The shared Process/Thread models own actual
empty ProcessState, cancellation-domain, native-pipe and descriptor objects.
No startup identity, private capture constructor or admitted image is
supplied. Modeled completion recovers Thread/candidate owners but leaves the
image empty; this is not successful native capture or attachment.

Controls cover combined status precedence on sealed refusal, retained owners
through the locked check and release after unlocking, no invocation or default
result recovery, the initial-capture cancellation mask, cancellation arriving
at native lock acquisition, native-error precedence and the existing exception
translations. A test-only wrapper around `pthread_rwlock_rdlock` requests
cancellation immediately after lock acquisition to distinguish the pre-lock
snapshot from a later read. The actual native capture exchange, later child
checks, replacement binding and complete attachment publication are explicitly
reported **UNREACHED**. Source preservation and hosted integration are separate
evidence. Domain saturation and native microthread scheduling are not modeled.

`PROCESS_FILESYSTEM_INITIAL_CAPTURE_SOURCE` selects an immutable old source for
this block alone. Use identical final controls and retain pre/post input hashes
for both runs, labeling the baseline **old-body/new-controls composition**.

The existing public Darling implementation supplies the Process/task lifecycle,
credential selection and retained component APIs. Independently written tests
use caller-owned native files. Primary public contracts used for the behavior
and its explicit limits are:

- [chdir/fchdir](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/chdir.2.html): relative path origin, directory search permission and unchanged cwd on refusal.
- [umask](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/umask.2.html): process mask, low nine permission bits and prior-mask result.
- [dup](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/dup.2.html): retained open description and independent descriptor flag; shared sequential offsets are covered by the subsequent regular-file description unit.
- [truncate/ftruncate](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/ftruncate.2.html) and [FileDescriptor resize](https://developer.apple.com/documentation/system/filedescriptor/resize(to:retryoninterrupt:)): writable grants, resizing and preservation of open-file offsets.
- [access](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/access.2.html), [stat/lstat](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/stat.2.html) and [readlink](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/readlink.2.html): real-ID access and explicit final-symlink behavior. The existing resolver/authority contract remains the source of internal policy refusals.
- [getdirentries](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getdirentries.2.html) and [statfs](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/statfs.2.html): whole records, issued directory positions and explicit undefined filesystem fields.

- [fork](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/fork.2.html): copied process attributes and shared open-file descriptions.
- [execve](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/execve.2.html): close-on-exec descriptors, surviving open files and retained cwd, root and mask. Clearing development Thread overrides follows replacement of their exact internal identities; no Darwin per-thread fork policy is inferred.

No private or proprietary Apple source, disassembly, decompilation or restricted
crypto implementation informed this change. AI assistance was used for implementation,
validation and review.
