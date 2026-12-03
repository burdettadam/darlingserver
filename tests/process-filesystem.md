# Process-owned development filesystem operations

This unit joins an actual `Process`'s task credentials to the existing retained
filesystem component. It is an internal development API. Ordinary startup does
not attach it, no RPC accepts its handles, and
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
Current guest credentials and the process mask reach the shared authority on
each operation. Existing content revision, set-ID clearing, read-only and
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
descriptor-ownership rules: guest descriptor-number allocation, `dup2` and
actual exec flag consumption are not implemented.

Reference, context, task and native descriptor retirement takes place after the
native locks have been released. Detach refuses while handles or selected
operations remain, then retires the entire session outside the Process lock.
Process destruction also owns its retained session. Poisoning the underlying
authority withdraws fresh and captured operations alike.

## Lifecycle boundaries still open

Development entry points refuse both pending managed checkout and active
replacement. A delayed publication also refuses after any intervening checkout,
including a canceled one. These checks do not implement fork-boundary capture,
successful exec inheritance, close-on-exec consumption or Process/Thread
teardown qualification. The stored descriptor flag is preparation for that
later coherent lifecycle work. No default startup or public syscall selects
this state, and the existing native descriptor, fileport, shared-mapping and
native-exec paths remain separate.

Full activation needs authenticated request admission, the selected protected
backing generation, exact fork and exec boundaries, an open-file-description
layer, all descriptor import/export/dup/close routes, shared writable mappings
and coherent teardown. The ordinary native owner can still rewrite its own
development files and records. Retaining an object is not native protection.

## Controls

`tests/run-process-filesystem.sh` compiles the actual
`src/process-filesystem.cpp` and `src/filesystem-process-state.cpp`, the actual
task credential implementation, and the actual path/authority/record layers.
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

## Contract and provenance

The existing public Darling implementation supplies the Process/task lifecycle,
credential selection and retained component APIs. Independently written tests
use caller-owned native files. Primary public contracts used for the behavior
and its explicit limits are:

- [chdir/fchdir](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/chdir.2.html): relative path origin, directory search permission and unchanged cwd on refusal.
- [umask](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/umask.2.html): process mask, low nine permission bits and prior-mask result.
- [dup](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/dup.2.html): retained open description and independent descriptor flag; shared sequential offsets are covered by the subsequent regular-file description unit.
- [truncate/ftruncate](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/ftruncate.2.html) and [FileDescriptor resize](https://developer.apple.com/documentation/system/filedescriptor/resize(to:retryoninterrupt:)): writable grants, resizing and preservation of open-file offsets.
- [access](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/access.2.html), [stat/lstat](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/stat.2.html) and [readlink](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/readlink.2.html): real-ID access and explicit final-symlink behavior. The existing resolver/authority contract remains the source of internal policy refusals.

No private or proprietary Apple source, disassembly, decompilation or restricted
crypto implementation informed this change. No undocumented per-thread
fork/exec semantics are inferred. AI assistance was used for implementation,
validation and review.
