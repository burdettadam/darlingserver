# Internal file and directory descriptions

This unit supplies shared regular-file descriptions for the explicit Process
development attachment. It adds sequential reads, counted sequential and
positional writes, checked seeks, shared append state and independent entry
flags. Ordinary startup remains unattached and
`FilesystemAuthority::productionActivationStatus()` remains `EOPNOTSUPP`.
No public RPC, guest descriptor numbering, native FD export, fork inheritance
or exec completion is introduced by the original development component. The
separately negotiated selected directory operation is described below.

## Ownership and admission

Each regular open or exclusive creation prepares a `RegularOpenDescription`.
It retains the exact authority and admitted data grant, an immutable access
mode, one cursor and one supported status flag: `DescriptionFlags::Append`.
These flag values are internal values, not native or Darwin flag encodings.
Unsupported values return `EINVAL` without changing state. Independent opens,
including opens through hardlink aliases, receive independent descriptions.
A duplicate shares the original description. Directory handles continue to
hold retained path anchors; regular data and seek operations reject them.

The Process entry retains its own close-on-exec flag. A duplicate starts with
that flag clear. Explicit internal get/set operations affect only that entry;
they neither alter a sibling flag nor perform any exec operation. Handles keep
their Process identity, attachment epoch and monotonically consumed serial.
They do not implement lowest-numbered allocation, `dup2`, or `F_DUPFD`.

Description object and shared-owner storage are prepared after reserving a
table slot and before possible native creation. Binding the returned grant
and publishing a reserved entry require no further description allocation.
Allocation failure releases the reserved slot. A later lifetime/publication
refusal can still follow an already committed namespace creation; it does not
roll that creation back or imply that no native effect occurred.

All new Process entry points use the existing exact registered Thread,
Process lifetime, attachment and credential admission. Pending or active exec
still refuses new development operations. An admitted operation retains its
description and session outside the native locks, so concurrent close can
remove the entry while that operation finishes. Detach still refuses while
operations or entries remain. An operation admitted before checkout is not
canceled retroactively; a later lifecycle unit must account for such work.

## Counted writes and failure evidence

`FilesystemAuthority::writeCounted` is a distinct internal operation. The
existing all-or-error `write` method keeps its complete-buffer loop and return
contract. Existing positional Process reads and all-or-error writes also keep
their contracts and never change the shared cursor.

A counted write attempts one native `pwrite` transfer, retrying a negative
`EINTR` result before reported progress. A positive short result completes
this transfer; the implementation does not silently write the remainder.
The actual reported bytes receive one content revision and the authority's
existing set-ID accounting. Native data sync and record publication then use
the existing component policy. This private retry and result contract is not
a complete guest syscall or signal-delivery ABI.

`CountedWriteOutcome` reports the requested length, reported transferred
length, selected start offset, whether that offset was selected and whether
native writing was attempted, together with a negative error when applicable.
The authority's completion state is sampled before releasing its mutex.
If Process admission refused before reaching an authority, that state is
absent. The publication field has three meanings:

| Publication | Meaning |
|---|---|
| `NotAttempted` | The operation did not enter the record commit step. Native bytes can still have changed, for example before a data-sync error. |
| `Confirmed` | The record commit returned success for the reported native progress. |
| `Unconfirmed` | The record commit was attempted but did not return success. Its snapshot may already have been renamed; this value does not imply rollback. |

`transferred` is the byte count reported by native `pwrite`. A negative native
result provides no reported bytes; the result does not promise that every
possible native failure left backing data unchanged. The existing conservative
poison policy remains in force once the mutation phase is entered. An allocation
failure after native progress also preserves that progress and poison state.

## Cursor outcomes

The description mutex covers sequential cursor selection, I/O and cursor
update. A successful read advances by the returned vector length. A counted
write advances to its selected start plus its positive reported byte count,
including when later sync or record publication fails. The authority then
refuses further data and seek operations if poisoned.

| Outcome | Cursor |
|---|---|
| Successful full or positive short sequential transfer | Advances by the reported bytes. |
| Sequential write reports bytes, then sync/publication fails | Advances by those reported bytes; poisoned authority remains unavailable. |
| Pre-admission, range, allocation or revision refusal before reported bytes | Preserves the previous cursor. |
| Native write reports an error or zero bytes | Preserves the previous cursor; the existing poison policy still applies. |
| Zero-length write, including append | Preserves the previous cursor; no native mutation or revision occurs. |
| EOF or zero-length read | Preserves the previous cursor. |
| Positional read, counted write or legacy write | Never changes the cursor, including on partial progress or error. |
| Failed seek | Preserves both the cursor and the caller's output. |

`developmentFilesystemDescriptionStatus` exposes in-memory cursor, access and
flag state for a live admitted handle, including after authority poison. This
diagnostic state does not read file data or restore authority. Status-flag
changes likewise affect only the in-memory description. Data and seek operations
continue through the authority and cannot use this diagnostic access to bypass
poison. Closing entries remains possible.

## Append and seek

Managed append selects native EOF, checks the selected range, performs the
native write, syncs and commits under one existing authority mutex interval.
That mutex covers all descriptions and aliases on this authority, including
other managed writes and truncation. A separate status call followed by a write
would not provide this property. Concurrent out-of-band native writers remain
outside the component contract.

Append is virtual description state. The retained native FD never receives
`O_APPEND`; positional operations continue to use their explicit offsets.
Append ignores the prior cursor when selecting a positive transfer's start.
A zero-byte append leaves that prior cursor unchanged. A later truncate does
not clamp any description cursor.

Seek supports beginning, current cursor and current file size with a signed
delta. Arithmetic handles `INT64_MIN` without signed negation overflow and
rejects negative results or values beyond native `off_t`. Invalid origins
refuse. Seeking beyond EOF does not enlarge the native file; a later write
creates the ordinary zero-filled gap. The existing 1 MiB development transfer
bound stays explicit. This unit does not silently split one append into
separately interleavable operations or claim arbitrary guest transfer sizes.

## Lock order and retirement

The existing deferred Process/Thread lock pair selects the registered lifetime,
current task credentials, groups and table entry. Task locking remains try-only
inside that pair; credential waits and group allocation happen after unlocking.
The selected description is retained without taking its mutex there.

After native admission locks are released, sequential operations take the
description mutex and then the authority mutex. Positional writes require only
the authority mutex. Authority operations never acquire a Process, Thread or
description lock. No task wait or callback into Process occurs while holding
the description mutex. The existing authority fault controls are per-instance
test seams and cannot reenter the volume.

Close and failed publication retire description, data-grant and native
descriptor ownership after the Process/Thread locks are released. The test
adapter observes real native operations and releases to check this boundary.

## Focused controls

Run `tests/run-open-file-description.sh`, or CTest
`darlingserver_open_file_description`. The actual production Process,
description, authority, resolver, records, typed image and task-credential code
is compiled. The existing small Process/Thread host containers remain explicitly
labelled registration/lifetime adapters. They do not prove guest lifecycle
execution. The publisher dependency is identical to the Process driver:
`DSERVER_IMAGE_PUBLISHER_ROOT` must identify a complete Darling source tree when
the server checkout is standalone. A missing publisher fails with a diagnostic.

The driver exercises both native handle profiles and actual published readonly
inputs. Controls cover duplicate/independent offsets, flags, signed seek bounds,
sparse data, actual shortened `pread` and `pwrite`, the legacy complete-buffer
loop, revision exhaustion, every existing mutation-publication fault point,
allocation failure before create and after native write, concurrent duplicate
reads, independent alias appenders, managed truncate ordering, close during
I/O, retained Thread death, delayed creation publication and exec refusal.
Native data and record state are inspected separately from method results.

Link wrappers that shorten a transfer forward an actual smaller native syscall
and verify its resulting bytes. Injected negative errors and zero returns are
identified separately. Native-call gates control scheduling without replacing
the implementation's locks. Allocation failure uses actual `operator new`.
No wrapper reports a successful native handle capture without invoking the
native operation. Descriptor counts, task ownership, native lock depth and
native FD append flags supply additional controls.

The counted guest-delivery worker has separate controls using an actual
retained descriptor for this component process's own address space. They cover
131089 authored bytes across bounded source chunks, all 1024 captured vectors,
zero and EOF destinations, representable-end EOF, positional preservation,
first and partial destination faults, aggregate bounds, whole-call shared
cursor exclusion, and retirement after native progress. The tests compare the
actual destination bytes, alias cursor and owner lifetime. They preserve every
older single-pending `PreparedOperation` and private 4096-byte control.

Both read-delivery helpers use the internal `BlockingSubmission` outcome.
A domain refusal keeps the callable, selected operation, image and captured
descriptor alive while the caller repeats the same authoritative publication
check used by the accepted callback. Dead, stale or otherwise invalid
selections keep their existing status and precedence. A still-current
selection preserves the existing sealed/exhausted compatibility exception;
domain cancellation alone supplies no new guest error. Refusal never consumes
the zero-default worker result, publishes the output count or advances the
description. Refused captures are released after the checker unlocks and
before any further suspension. Accepted partial-delivery commits are unchanged.

The refusal controls select an operation, seal only its fixture domain and
then invalidate the selected Thread, Process, image, admission epoch or
published owner. Scalar, vector and positioned paths also cover current and
cancellation-only selections. They compare actual destination bytes, counts,
the shared cursor, native worker starts and final image/descriptor retirement.
The adapter uses actual domain enrollment and callback accounting around its
existing native-worker seam. It does not model native `std::thread` launch
failure or the real microthread queue; `blocking_offload` covers production
submission preparation, refused ownership and queue/suspension boundaries.
These controls introduce no production seal caller or guest refusal policy.

Those memory controls use the existing owned test fixture. They do not establish
initial-image supervisor admission, nonforcing guest page permissions, guest
mapping replacement, syscall cancellation or actual Mach-O execution. The
separately configured hosted initial-image profile must qualify those guest
outcomes before this transport is described as guest acceptance.

## Selected immutable directory streams

`DirectoryOpenDescription` shares the existing table's retained directory
object and alias lifetime. Its position and issued-cookie set are protected by
one description mutex. The authority supplies dot, dot-dot and immediate
recorded children, using the same immutable IDs and kinds as stat. The checked
legacy and wide emitters use the pinned public x86_64 dirent layouts and zero
padding. One request prepares at most 65536 whole-record bytes; capacity-limited
short success is separate from failed destination delivery.

The counted worker holds that description across record and base-cookie
delivery. It commits only after both callbacks report their exact expected
counts. Any short or erroneous callback preserves the cursor and returns
`EFAULT`; data written before refusal may remain. EOF writes basep without
inspecting the record address. There is no optional wide EOF footer. SET zero,
SET a previously issued cookie and CURRENT zero are the supported seeks.
This initial-image profile writes an 8-byte base for either layout and refuses
an unqualified Process architecture.

Directory delivery also uses the retained `BlockingSubmission` outcome. Its
stateless publication checker is shared by accepted callback checkpoints and
the caller's domain-refusal recheck. When submission returns a refused outcome,
the captured operation, image and descriptor remain owned by that outcome
while the same directory-or-development publication, architecture, image
binding and published-owner checks run. An established invalid-selection
status keeps its existing precedence; a still-current selection, including
cancellation alone, preserves the compatibility exception. The defensive
worker `EIO` initializer is never treated as an admission result. Earlier
Thread origin/stack validation and other submission exceptions retain their
existing behavior; the component adapter does not model those checks.

The sealed-domain controls exercise both native handle profiles, including
Process/Thread death, changed image/admission, pending exec, architecture
precedence and an unpublished-owner refusal. They compare untouched record
bytes, base cookie, output count and a nonzero directory position, as well as
absence of worker/delivery starts and final image/descriptor retirement after
native locks are released. Ownership throughout the checker follows from the
retained submission in the reviewed source; these controls observe final
release rather than an intermediate point inside the locked recheck.
Unpublished-owner `EOPNOTSUPP` is exercised through the actual readonly
publication check. The later exact published-image-pointer mismatch `ESTALE`
branch is source-reviewed only: this development fixture has no selected
startup identity and does not dynamically reach that branch.

The focused controls exercise exact and malformed callback completion, invalid
stage order and reuse, legacy and wide cookie issuance, independent opens,
long-name refills, a larger-than-batch request, actual partial record/base
writes at an unmapped boundary, retirement between outputs, alias exclusion,
allocation-free acceptance and accepted-work image lifetime. The existing
development table remains object-only for directories: its test adapter binds
a description only to an already selected component operation. These controls
do not synthesize selected startup or public lease admission. The hosted
initial Mach-O gate remains responsible for exported libc and guest-memory
qualification, including nonforcing permissions. Native cancellation parity
is not claimed by the retained accepted-work control.

## Public contracts and remaining scope

The API contracts used are Apple's archived manuals for
[dup](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/dup.2.html),
[read](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/read.2.html),
[write](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/write.2.html),
[lseek](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/lseek.2.html),
[fcntl](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/fcntl.2.html),
[open](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/open.2.html)
and [getdirentries](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getdirentries.2.html).
The historical POSIX append interval and capacity-limited write contract is
also available in the official [FIPS 151-2 publication](https://nvlpubs.nist.gov/nistpubs/Legacy/FIPS/fipspub151-2.pdf).
Only public contracts and this project's source were used; no external Apple
implementation or restricted material was inspected.

This bounded description layer does not implement pipes, devices, sockets,
mutable directory streams, asynchronous I/O, native descriptor import/export,
fileports, mmap, generic fcntl, guest descriptor allocation, trusted production
generation admission or actual fork/exec activation. Per-thread cwd inheritance
still has no inferred rule. Held StackPool and libkqueue work is untouched.
