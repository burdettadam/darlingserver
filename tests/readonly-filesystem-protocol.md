# Authenticated read-only descriptor transport

This is an internal native transport for the selected startup filesystem.
The optional initial-image profile can negotiate counted delivery to ordinary
guest destinations through an independently retained native memory owner.
Production filesystem selection and later guest fork/exec inheritance remain
unavailable. Public routing and guest acceptance require the corresponding
explicit XNU and hosted-test profiles; these host controls alone do not
qualify them.

## Wire contract

The protocol is defined in
[`readonly-filesystem-protocol.h`](../include/darlingserver/readonly-filesystem-protocol.h)
and the bounded schemas in
[`generate-rpc-wrappers.py`](../scripts/generate-rpc-wrappers.py).
Version remains **1**. All 152 prior call schemas, flags, numbers, field ordering
and generated C prototypes remain unchanged. Directory enumeration and selected
volume metadata are appended after typed directory operations.
Capabilities are additive; a caller must negotiate supported operations through
the existing status call before using appended call numbers.

| Number | Call suffix | Request | Successful result |
| --- | --- | --- | --- |
| 124 | `readonly_filesystem_status` | No body | Version, path capacity, read limit, capabilities |
| 125 | `readonly_filesystem_open` | Inline absolute path and byte count | Owned inert writer and recorded metadata |
| 126 | `readonly_filesystem_read_at` | Borrowed writer, unsigned offset, count | Bounded bytes; shared cursor unchanged |
| 127 | `readonly_filesystem_classify` | Borrowed captured descriptor | Explicit Native or Managed route |
| 128 | `readonly_filesystem_read` | Borrowed writer, count | Bounded bytes; shared cursor advanced once |
| 129 | `readonly_filesystem_seek` | Borrowed writer, signed displacement, origin | Committed shared offset |
| 130 | `readonly_filesystem_describe` | Borrowed writer | Recorded metadata, shared offset, access and flags |
| 131 | `readonly_filesystem_set_flags` | Borrowed writer, private flags | Operation status |
| 132 | `native_pipe_create` | No body or imported descriptor | Two owned blocking pipe endpoints with CLOEXEC |
| 133 | `readonly_filesystem_open_policy` | Inline absolute path, byte count, final-symlink policy | Owned inert writer and recorded metadata |
| 134 | `readonly_filesystem_regular_stat` | Borrowed writer | Explicit policy-selected stat scalars |
| 135 | `readonly_filesystem_regular_path_stat` | Inline absolute path | Regular stat scalars |
| 136 | `readonly_filesystem_path_stat` | Inline absolute path and final policy | Recorded kind and stat scalars |
| 137 | `readonly_filesystem_path_stat_dispatch` | Inline path and final policy | Namespace route, kind and stat scalars |
| 138 | `readonly_filesystem_path_stat_cwd` | Inline cwd-relative or absolute path and final policy | Namespace route, kind and stat scalars |
| 139 | `readonly_filesystem_cwd` | Operation and bounded path | Explicit namespace route |
| 140 | `readonly_filesystem_open_cwd` | Inline cwd-relative or absolute path and final policy | Owned inert writer and metadata |
| 141 | `readonly_filesystem_classify_dispatch` | Borrowed captured descriptor | Explicit Native or Managed route |
| 142 | `readonly_filesystem_classify_owned_pipe` | Borrowed captured descriptor | Legacy Native, Managed lease, or owned pipe with endpoint access |
| 143 | `readonly_filesystem_read_guest` | Borrowed captured descriptor, destination address, count, mode and signed offset | Actual native delivered count |
| 144 | `readonly_filesystem_readv_guest` | Borrowed captured descriptor, mode, signed offset and four bounded vector slices | Actual aggregate native delivered count |
| 145 | `readonly_filesystem_open_path` | Inline cwd-relative or absolute path, final policy and options | Owned regular/directory inert writer and metadata |
| 146 | `readonly_filesystem_open_at` | Captured directory, inline path, final policy and options | Same typed open result |
| 147 | `readonly_filesystem_stat_at` | Captured directory, inline path and final policy | Recorded kind and stat scalars |
| 148 | `readonly_filesystem_descriptor_stat` | Captured regular/directory lease | Recorded kind and stat scalars |
| 149 | `readonly_filesystem_descriptor_cwd` | Captured directory lease and process/thread operation | Operation status |
| 150 | `readonly_filesystem_descriptor_path` | Captured directory lease and capacity | Canonical path with terminating NUL |
| 151 | `readonly_filesystem_classify_node` | Captured descriptor | Namespace route, managed kind and access |
| 152 | `readonly_filesystem_descriptor_flags` | Captured regular/directory lease, get/set operation and flags | Kind, access and shared status flags |
| 153 | `readonly_filesystem_directory_read` | Captured directory lease, record address, count, base address and layout | Actual complete record bytes delivered |
| 154 | `readonly_filesystem_directory_seek` | Captured directory lease, signed cookie and origin | Committed directory position |
| 155 | `readonly_filesystem_statfs_path` | Inline path and three bounded name capacities | Semantic selected-volume fields and names |
| 156 | `readonly_filesystem_statfs_descriptor` | Captured regular/directory lease and three name capacities | Same selected-volume result |

The base selected capability mask remains **131071**. Successful publication
of the optional initial-image memory owner adds delivery bit **131072** and
directory bit **262144**, producing **524287** for that Process image. The
initial x86_64 image also adds enumeration bit **524288**, producing **1048575**.
The historical delivery capability group remains **262143**. Merely compiling
the new calls, preparing a channel or selecting the filesystem does not
advertise destination ownership or these appended groups.

| Bit value | Capability |
| --- | --- |
| 1 | Inert writer |
| 2 | Positional read |
| 4 | Recorded metadata |
| 8 | Sequential read |
| 16 | Seek |
| 32 | Description status |
| 64 | Shared status flags |
| 128 | Explicit classification |
| 256 | Owned native pipe creation |
| 512 | Explicit final-symlink policy |
| 1024 | Explicit regular-file stat projection |
| 2048 | Regular path stat |
| 4096 | Typed path stat |
| 8192 | Path stat namespace dispatch |
| 16384 | Cwd-aware path operations |
| 32768 | Cwd open and descriptor namespace dispatch |
| 65536 | Typed owned-pipe dispatch |
| 131072 | Counted guest scalar/vector delivery with a published initial-image owner |
| 262144 | Typed directory descriptions, relative anchors, retained cwd and canonical paths |
| 524288 | Initial x86_64 immutable directory enumeration, cookie positioning and selected-volume metadata |

The path capacity is 4096 bytes; an accepted path contains 1..4095 absolute
non-NUL bytes, excluding a terminator. The older reply-buffer reads retain
their 0..4096-byte contract. New counted calls accept an aggregate through
`INT64_MAX`; they do not allocate a request-sized source buffer or turn the
private chunk limit into a public count rejection. Scalar destination addresses
and vector addresses are fixed-width integer values resolved only through the
admitted image owner. No request supplies that owner or a memory descriptor.
Every envelope has initialized alignment padding, exact byte length,
descriptor count and canonical descriptor indices before registration or
descriptor extraction. Bounded inline arrays retain zero unused tails.

Vector metadata is one captured request containing 1..1024 tuples. Zero entries
return `EINVAL` before the counted Process operation; a valid nonempty vector
array whose lengths are all zero still requests zero bytes. Each
tuple is a little-endian 64-bit address followed by a little-endian 64-bit
length. Four 4096-byte slices carry up to 256 tuples each; the declared vector
count determines each slice's exact used length. This encoding carries no
native `iovec` layout or guest structure padding. The receiving handler checks
the aggregate length before starting one Process operation. The client must
capture all metadata before sending; the Server never reads a guest vector
array by numeric PID. Sequential mode is 0 with offset 0; positional mode is 1
with a nonnegative signed offset.

Wire values are private: Native is 0, Managed is 1; seek origins Begin, Current
and End are 0, 1 and 2; read access is 1; APPEND is the older shared status bit,
also 1. The handler maps internal enums explicitly. In particular the internal
`DataAccess::Read` ordinal is not its wire encoding. Unknown seek origins or
status bits reach the server as structurally valid requests and return
`-EINVAL`. Local malformed envelopes use the provider's bad-message status.

The original open continues to follow final symlinks. The appended policy call
accepts only private Follow=0 and Reject=1. Reject refuses a final symbolic link
with `-ELOOP`; prefix links still traverse the existing recorded resolver.
Invalid values return `-EINVAL` before Process selection, lease reservation or
opening. Both entries share path validation, typed resolution and lease
publication. The new policy requires capability 512; it does not change the
legacy adapter's existing capability requirement of 511. Public open flags,
relative paths and directory descriptors remain outside this private entry.

Recorded metadata contains regular-file kind, UID, GID, mode, size, logical
links and content revision. Description status appends the shared offset,
access and flags. It is not native pipe stat and is not a complete public Darwin
stat layout. Setting APPEND changes shared description state without granting
write access or changing the inert writer's native file flags. Native CLOEXEC
belongs to each alias independently.

## Typed directory descriptions

The new open operations admit read-only regular files and directories through
the same selected Process table. An entry retains an object, its existing
inert-writer lease and exactly one typed description. A directory description
has shared status and a separately negotiated enumeration cursor. Directory
open checks effective guest read permission and ordinary native permission;
retained `fchdir` independently checks current effective search permission.
The existing paired Process/Thread publication checks guard both process cwd
and per-thread cwd. Clearing a thread override continues to use the existing
no-descriptor CWD operation.

Open options are DIRECTORY=1 and NONBLOCK=2. Final-policy Follow/Reject keeps
its existing resolver meaning. New descriptor flags expose APPEND=1 and
NONBLOCK=2 with GET=0 and SET=1; GET requires input flags zero. Both bits are
shared across aliases. NONBLOCK does not change regular-file read scheduling.
The older description and set-flags providers keep their exact APPEND-only
view and preserve the separately held NONBLOCK bit. Native alias CLOEXEC
remains a per-slot choice, independently of these description flags.

A numeric relative anchor is captured directly by the mandatory SCM_RIGHTS
input of one request. The handler admits its identity and directory kind; no
additional client alias is required. Absolute paths use the no-FD operation
and ignore an unused caller dirfd, including a closed slot. The common Server
operation also ignores its unused directory argument for an absolute path.
Valid regular and owned-pipe anchors return `ENOTDIR`; invalid or foreign
descriptors return `EBADF`. Typed descriptor stat uses the recorded object,
not the inert endpoint. Older classifiers and regular-data RPCs keep their
regular-only admission contract.

Directory paths are reconstructed from the authority's root and parent/name
graph and checked against retained native object identity. The public capacity
is 1024 bytes including NUL. A longer result fails before guest output; a
successful reply carries exactly one final terminator and no embedded NUL.
Regular-file or owned-pipe pathname queries return `EOPNOTSUPP` in this
increment. Writable filesystems, arbitrary inherited descriptors,
later selected fork/exec and production activation remain outside this group.

## Immutable directory enumeration and volume status

The enumeration group uses the same directory description and retained graph
object. Dot, dot-dot and immediate children come from the immutable authority;
their file IDs and kinds agree with its existing stat identity. No backing
directory iterator or host pathname is consulted. Aliases share one description
mutex, position and bounded issued-cookie set; independent opens have their
own stream. SET accepts zero or a cookie previously issued by that description.
CURRENT accepts offset zero and issues the returned position. Other seeks fail.

Layout 1 emits legacy records with 32-bit inode, 8-bit name length, name offset
8 and 4-byte alignment. Layout 2 emits wide records with 64-bit inode and next
cookie, 16-bit name length, name offset 21 and 8-byte alignment. Both terminate
names and zero record padding. Width or next-record capacity refusal occurs
before delivery. The initial x86_64 profile writes an 8-byte signed-compatible
base cookie for both layouts; another Process architecture is refused.

One call prepares at most 65536 whole-record bytes under the shared description
lock. Larger representable requests may return that short batch; zero requests
are invalid. The retained image owner must report exact delivery of the records
first, followed by exact delivery of the base cookie. A short or failed record
write returns `EFAULT`, does not attempt basep, and preserves the position. A
short or failed base write also returns `EFAULT` and preserves the position.
Already written bytes are not rolled back. Only exact acceptance of both
outputs commits the next position and issued cookies, without allocation or
native work. EOF ignores the record address but still writes basep. No optional
wide EOF footer is written. Retirement between the outputs refuses the next
stage; an accepted callable owns its operation and image until completion.
This does not establish native mid-wait cancellation parity.

Statfs replies carry fixed-width semantic fields, an availability mask and
independent type/mount/source capacities of 16/1024/1024 including NUL. Available
values are the existing guest device identity, read-only flag, distinct recorded
object count and logical names `recorded`, `/`, and `recorded:` plus the volume
identifier. Allocation geometry, free capacity, mounting uid and numeric type
or subtype remain absent and zero on the wire. Public projectors represent
those unavailable scalar fields as the documented -1 sentinel. Neither host
filesystem capacity nor a backing pathname is reported. Path and retained
regular/directory operands select the same authority metadata; an owned pipe
does not select a host filesystem. These operations do not change any cursor.

## Admission, classification and ownership

The existing dispatcher authenticates the native Process through its message
credentials and selects its registered Thread. Call handlers use that selected
Thread and its Process. No request carries a caller-selected credential tuple
or a server development handle. These controls do not independently establish
native caller-thread identity beyond the existing registered-thread selection.

An open transfers an inert pipe writer. The server alone retains the data
authority and the shared open description. An operation sends its captured
native descriptor through SCM_RIGHTS; the generated Call owns the received
reference until destruction. Process duplicates before inspecting it, retains
the duplicate through selection and work, and matches its kernel object to a
current owned lease. Native aliases and queued messages therefore retain the
same description without per-alias close RPCs or numeric-FD caches.

Classification succeeds as Managed only for a valid owned writer admitted by
the selected Process. A non-FIFO object or positively retained server-created
ordinary pipe can return Native explicitly. Unknown ordinary readers/writers,
reopened read/read-write/path-only endpoints, foreign leases and retired
leases remain refused. An absent table entry or different access mode never authorizes native
fallback. This conservative boundary avoids a global identity registry in this
slice; public routing of ordinary pipes remains a required future decision.
The caller must retain the same descriptor across classification and its next
operation; a Native result does not authorize reuse of the original numeric
descriptor after another thread replaces it. All errors remain terminal.

The new typed classifier distinguishes the admitted pipe endpoint required by
the optional initial stream profile. Native=0 is reserved for a positively
selected Legacy namespace; Managed=1 describes an admitted immutable lease;
OwnedPipe=2 carries Read=1 or Write=2 for the captured native endpoint. Other
routes carry zero access. This operation does not authorize other selected
native object classes. Startup pipes permit only the child's authored direction.
Existing whole-pipe classification retains its prior behavior, while this new
contract supports one-direction endpoints only. Old classifiers keep their
unchanged schemas and route values.

Sequential read, seek and flags serialize through the shared description lock.
The Process prepares a result outside its publication locks, rechecks Thread,
Process, attachment, exec epoch and live lease membership, and commits the
description while the final admission remains held. A rejected staged result
does not advance the cursor or change flags. Positional reads never change the
cursor. A successful commit precedes reply allocation and delivery: **a lost
reply does not undo that operation and must not be retried as a new read, seek
or flag change**. This is not a qualified public memory-fault or cancellation
contract.

The appended guest-delivery calls use a separate `CountedReadOperation`; they
preserve the old single-pending `PreparedOperation` contract. One accepted
native worker owns the descriptor capture, selected source, destination image
and copied vector metadata. It holds the shared description mutex across every
4096-byte source chunk and destination segment. Each actual native write count
is accepted immediately without allocation, then the shared cursor commits
once when the operation finishes. A later fault, error or retirement returns
the positive delivered prefix. Positional delivery never changes the cursor.
Zero-length and source-EOF reads still validate the source and image binding
but never inspect or touch a destination. Lost replies neither roll back
destination bytes nor authorize a replay.

The existing initial cancellation check and accepted-work lifetime remain in
use. A negative native interruption is not retried; reported progress before
a later interruption is preserved. This does not establish cancellation or
signal delivery parity while a public read is suspended: accepted work can
finish after its calling stack retires, and the profile has no new mechanism
to interrupt a native destination write midway. That broader public behavior
requires separate qualification.

## Atomic close-on-exec receive

A bounded RPC that returns a descriptor requires a provider macro named
`dserver_rpc_hooks_receive_message_cloexec`. This applies to both read-only open
entries and owned native pipe creation. The provider must install received
rights atomically with
close-on-exec already set. The XNU provider opts in through a scoped native
receive mode; legacy RPC receive flags and the S2C processing body are retained.
The push-reply acknowledgment implementation is not changed by this slice.

An old provider without that macro still compiles. The explicit open wrapper
returns `dserver_rpc_hooks_get_unsupported_status()` before copying input,
entering its atomic scope or sending a request. That optional status hook
defaults to the existing bad-message hook; XNU supplies `-EOPNOTSUPP`. A plain
function without the receive macro does not opt in. Other wrappers continue
using their existing receive provider. No post-receive `F_SETFD` repair is used
to claim atomic receipt.

Successful outputs are published after complete reply validation. Any operation
failure or malformed reply preserves caller outputs. Open errors contain index
`-1`, no rights, and otherwise zero fields. Generated reply ownership begins
before the first allocation; failed reply allocation, queueing or delivery
releases its inert writer. Unexpected received rights are closed before an
error returns. An ignored successful output descriptor is also closed.

## Focused controls

Run the actual generated transport and extracted real handlers with:

```sh
sh tests/run-readonly-filesystem-protocol.sh
READONLY_PROTOCOL_SANITIZE=1 sh tests/run-readonly-filesystem-protocol.sh
```

| Control | Production code exercised | Boundary covered |
| --- | --- | --- |
| Generator | Real generator and generated headers | Frozen prior 142, 144 and 152 schemas and older layouts/prototypes, bounded inline schemas, owned replies, scoped receive hook |
| Native client | Real generated C wrappers and validators | Exact envelopes, scalar/byte output preservation, negative statuses, bounds, malformed tails/padding/rights, atomic CLOEXEC receipt |
| Old provider | Same generated source without the new hook | Compiles, refuses open before send/atomic/input access, preserves outputs |
| Handler dispatch | Generated classes, actual handlers, production Message and FD | Selected Thread forwarding, enum/flag mapping, initialized replies, descriptor ownership, delivery failures without replay |
| Queue | Production MessageQueue with native datagrams and credentials | Full inline envelope sizing, five-operation batches, queued descriptor lifetime, truncation and cleanup |
| Registration | Actual dispatcher against registry seams | Structural validation precedes registration, reply-address changes and descriptor extraction |

The appended controls additionally cover wide scalar counts and offsets,
1024-vector framing and little-endian decoding, aggregate and slice bounds,
empty canonical refusals, captured descriptor ownership, and a lost vector
reply after one committed Process operation.

Enumeration controls cover both layout choices, wide counts and addresses,
cookie requests, record reply bounds, statfs availability and independent name
capacities, canonical error replies, and captured descriptor retirement. The
three new descriptor calls explicitly preserve the ordinary quiet-`EBADF`
transport treatment. Actual record/base delivery and shared-cookie state are
covered by the separate open-description component controls.

The client peer is a transport fixture. The handler tests use explicit
Process/Thread seams; they do not prove filesystem admission. Separate Process
tests exercise the production staging and lease selection. The actual Server
fixture links the real generated transport and dormant adapter and must be
built/run separately; focused results alone are not that runtime evidence.

The existing legacy reply ownership suite remains available through
`sh tests/run-rpc-reply-fd.sh`. In a ptraced executor LeakSanitizer may terminate
before reporting; preserve that failure and, when applicable, rerun with
`ASAN_OPTIONS=detect_leaks=0` to obtain address/undefined-behavior checks. That
rerun is not leak-sanitizer evidence; native descriptor-count controls remain
separate.

## Provenance

The wire behavior is a new private contract specified by this header and its
schemas, built on the repository's existing generator, Message/FD ownership,
Process filesystem admission and regular open-description implementation. ABI
preservation controls freeze the original pre-transport schemas and the first
descriptor milestone at `09a4e608`. New tests derive from the bounds, ownership,
admission, output-publication and shared-state requirements above, not an
application-specific trace. No undocumented Apple behavior, restricted source,
third-party implementation copying or new dependency is introduced.

The new vector call's positive-count requirement follows the documented
`readv` invalid-count error in Apple's archived
[read manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/read.2.html)
and the 1..`IOV_MAX` input range in the
[POSIX readv text](https://man7.org/linux/man-pages/man3/readv.3p.html).
The target's existing public vector limit remains 1024; the historical
manual's older upper bound is not imported.
`guestVectorDispatch` distinguishes zero entries from one zero-length entry.
This correction changes no prior RPC schema or private read contract.

Typed directory admission and retained cwd use the public
[open](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/open.2.html)
and [chdir/fchdir](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/chdir.2.html)
contracts for effective permission checks and unchanged cwd on failure.
The new flag/path group follows the public
[fcntl](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/fcntl.2.html)
status-sharing and `F_GETPATH` interface. These operations reuse the existing
authority, retained path context and native alias ownership; no application
name or input pathname is used as a compatibility exception.

Enumeration uses the public
[getdirentries](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getdirentries.2.html)
whole-record, EOF and issued-position contract and the target's pinned public
dirent declarations. The bounded two-output acceptance rule above is explicit
for this selected provider; no undocumented partial-fault behavior is inferred.
The public
[statfs](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/statfs.2.html)
contract defines the undefined-field sentinel. The metadata projector reports
availability rather than inventing native allocation geometry.

The four directory operations that directly borrow a caller descriptor
(`open_at`, `stat_at`, `descriptor_cwd`, and `classify_node`) explicitly mark
bad-descriptor send errors as ordinary failures. Their generated wrappers
return the native error without a diagnostic, restore the atomic scope, and
leave outputs untouched. The transport cannot distinguish a closed input
descriptor from an invalid transport socket for this error; either still
fails. No precheck, extra descriptor alias, retry, or wire change is added.
Real local `SCM_RIGHTS` controls cover closed positive slots, empty peer
queues, connection reuse, and unchanged diagnostics for other send failures
and earlier unannotated calls. These are transport controls, not guest-runtime
qualification.

The final-component policy follows the public
[Apple open contract](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/open.2.html):
`O_NOFOLLOW` refuses a symbolic-link target with `ELOOP`. The private policy
passes through the existing recorded resolver; it does not activate that
public flag or claim a complete public open implementation.

## Appended regular-file stat operation

Capability 1024 advertises the operation, not that a selected authority has a
reporting policy. The operation borrows the same authenticated writer, obtains
one authority status, projects it through recordedRegularStat, and rechecks
Process, Thread, image and lease publication. An unbound reporting policy
returns ENODATA. The generated scalar schema transports no native structs,
remote pointers or new descriptors. Shared producer/consumer structural
validation requires the base availability groups, valid nanoseconds and zero
birth fields when birth is absent. The checked Darwin projector independently
checks layout widths. No cursor or description flags change, and no public
syscall or startup reporting assignment is activated. Native fixture coverage
is not an actual selected guest transport qualification.
