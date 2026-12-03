# Matched ordinary managed-exec protocol controls

The connected protocol selects a Process-owned pending attempt, carries a pinned
readable source object for direct Mach-O execution, and defers the existing
ordinary credential effect until matched loader completion. The current private
protocol is version 3. It supplies no privilege-bearing credential candidate,
trusted guest ownership decision, new saved-ID formula or full guest fork/exec
qualification.

The [acknowledged cancellation increment](exec-cancellation.md) adds production
`exec_cancel` handling and the matching returning-failure caller. Its focused
controls pass 133 Process/RPC, 96 generated transport and 57 constructor checks.
The protocol-1/2 measurements below remain historical results of their named
sources; they are not new guest qualification or the current assertion counts.

## Production boundary exercised

The existing `mldr_path` request returns a named protocol version. Callers check
that value before sending the changed request. `checkout` returns a nonzero
attempt and immutable Process identity; its version-2 request also accepts the
direct source descriptor. The private `__mldr_exec` carrier contains canonical
`2:<process identity>:<attempt>`. `__mldr_exec_fd` contains a canonical native
integer in `0..INT_MAX`. The shared header rejects malformed numbers, duplicate
entries and alternate tuple versions, preserving outputs on failure. Loader
controls separately reject an image carrier without a tuple. Neither carrier
supplies credential authority.

For a direct source, `noteExecCheckout` uses the real `ReadableObject` layer to
pin a readable regular descriptor before publishing the attempt. An unbound
script attempt retains a null image reference. `ExecCheckin` requires the exact
calling Process incarnation, pending attempt, valid architecture and main-thread
role. Before selecting that attempt or replacing task state, its received image
descriptor must match the held object. Missing or unexpected descriptors return
`EINVAL`; a different object returns `ESTALE`. Native pinning errors propagate.
A pathname rename, unlink or caller descriptor-number reuse cannot replace the
held source reference. This establishes object identity, not immutable file
contents or authority to honor set-ID metadata.

Successful selection retires the old cohort, establishes the ordinary
replacement task and loader registration, and keeps the ordinary exec credential
effect pending. Legacy `Checkin` cannot select a managed replacement. Active
replacement refuses new checkout and credential/group mutation; reads still
use committed state. Cancellation retires only its own pending image reference.
Cohort retirement, completion and death release image owners outside the Process
lock.

`ExecComplete` must carry the same active tuple after replacement preparation
is ready. The implementation waits for a retained credential task only outside
the Process lock, then reselects the current task and active tuple. Only a
matching completion invokes the existing locked ordinary exec effect, clears
active state and emits `NOTE_EXEC`. Replayed, foreign, zero, stale or premature
completion cannot commit it.

Task, thread and semaphore staging happens before publication. Allocation
failure leaves the old committed task intact; unpublished resources and
retained objects are released outside the Process and main Thread locks. The
controls use small native task/thread adapters and do not execute duct-tape task
construction or reproduce the saved-ID formula.

## Actual-source Process and RPC controls

```sh
sh tests/run-exec-attempts.sh c++
ASAN_OPTIONS=detect_leaks=0 EXEC_ATTEMPTS_SANITIZE=1 sh tests/run-exec-attempts.sh c++
```

The driver extracts the complete production `notifyCheckin`, `noteExecCheckout`,
`noteExecFailed`, `notifyDead`, `credentials`, `setGroups`, `beginExecReplacement`
and `completeExecReplacement` bodies, plus the actual `Checkout`, `Checkin`,
`ExecCheckin` and `ExecComplete` call handlers. The actual `Thread::_dispose`
body also checks that unpublished and retired native objects preserve the
current context, while exact-current disposal releases its self-reference
outside the Thread lock.

The first argument chooses the compiler, defaulting to `CXX_FOR_BUILD`, then
`CXX`, then `c++`. The optional second argument selects a source tree. Current
sources link their actual `readable-object.cpp`, `filesystem-object.cpp` and
`utility.cpp`; the fixture does not mirror their identity logic or supply a
competing `FD` definition. Only the older, pre-library historical source path
uses the original descriptor adapter.

All original 79 protocol-1 assertions remain. They retain the A-delayed /
B-complete / C-start sequence; cancellation, cohort, overflow and monitor-setup
rollback; exact tuple selection; deferred ordinary completion; credential writer
exclusion; readable committed state; replay; cleanup-time death; retained-task
contention and reselection; every native staging allocation; and disposal.
Independent native threads provide lock-availability observations.

The 31 additional assertions exercise real temporary files, hard links, rename
and unlink, descriptor reuse, missing/wrong/writable/closed/path-only/nonregular
input, unpublished-pin allocation failure, selected-source retention,
per-attempt cancellation, cohort/death cleanup, and actual RPC handler
forwarding. Wrapped native `close` observes exactly which held reference is
released; another thread checks release occurs outside the Process lock.
All connected image controls restore the descriptor count.

The task adapter records the existing ordinary credential effect without
predicting its saved-ID result. Monitor setup injection proves checkout-state
rollback; the separate monitor registration control covers real epoll
registration. These host assertions do not fill guest acceptance gates.

## Generated transport and shared-carrier controls

```sh
sh tests/run-exec-protocol-transport.sh cc
ASAN_OPTIONS=detect_leaks=0 EXEC_PROTOCOL_SANITIZE=1 sh tests/run-exec-protocol-transport.sh cc
```

The driver runs the selected tree's actual RPC generator and compiles the
produced C wrappers with existing native Linux socket hooks. It includes the
production shared header directly. Argument one selects C, defaulting to
`CC_FOR_BUILD`, then `CC`, then `cc`; argument two optionally selects the source
tree; argument three selects C++, defaulting to `CXX_FOR_BUILD`, then `CXX`, then
`c++`. The existing `darlingserver_exec_protocol_transport` CTest registration
passes both configured compilers. No additional host case is registered.

Real Unix datagrams and `SCM_RIGHTS` exercise `mldr_path`, two-descriptor
`checkout`, and one-descriptor `ExecCheckin`. Matched replies carry the named
version and full-width tuple. Short, oversized and unexpected-descriptor replies
fail before publishing outputs; unexpected received descriptors are closed.
Source and pipe descriptors retain the caller's ownership and flags. The
original 46 assertions remain, with 21 additional image parser and transport
assertions. They cover the integer bounds, exact capacity, untouched error
outputs, canonical spelling, absent/duplicate/malformed environment entries,
ancillary positions and actual source transfer.

A pre-versioned `mldr_path` reply is rejected by its size. A protocol-1 query has
the same reply shape as version 2 and returns its version normally: the actual
caller must compare that value before using the version-2 request. The generic
wrapper does not perform that caller policy. This fixture does not run an old
server binary or probe an unknown RPC.

### Generated server constructor with the real Message class

The same registration also compiles the selected generator's complete
`Checkout` constructor and destructor unchanged, with a minimal Call base and
the real `src/message.cpp`. Native `SCM_RIGHTS` is received directly into a real
Message. Its 57 assertions check normal and reversed wire indices, duplicate
indices, out-of-range or negative fields, missing ancillary entries, exact
native pipe identity, independent sender ownership, Message retention, one
close per received descriptor and the original final descriptor count. A
snapshot-allocation failure occurs before any ownership transfer and leaves
Message responsible for all received descriptors.

Wire indices refer to the original ancillary list, while
`Message::extractDescriptorAtIndex` refers to the remaining list. For requests
with more than one input descriptor, the corrected generator snapshots that
list first and transfers each original native descriptor by value. Duplicate
indices can transfer it only once. One-input requests keep the existing path
and allocation behavior. Checkout is currently the only multiple-input request;
`mach_sq_attach` has two reply descriptors, so it does not exercise this path.
The companion exercises actual construction and ownership, without the full
Call factory or guest execution.

Fixtures compile with `-Wall -Wextra -Werror`. Generated-code includes retain
local accommodations for pre-existing generator diagnostics. Only the unchanged
Message translation unit receives `-Wno-sign-compare` for its existing
`sendMany` comparison. The fixture's own C++ diagnostics remain strict.

## Reproducing the published protocol-1 baseline

From the server repository, stage the exact published source without moving a
checkout:

```sh
baseline=$(mktemp -d)
git archive 041e85eda5c74ab7b118fa02dff29ac53eaa8e84 \
    src/process.cpp src/call.cpp src/thread.cpp src/message.cpp \
    src/readable-object.cpp src/filesystem-object.cpp src/utility.cpp \
    scripts/generate-rpc-wrappers.py include internal-include |
    tar -x -C "$baseline"
sh tests/run-exec-attempts.sh c++ "$baseline"
sh tests/run-exec-protocol-transport.sh cc "$baseline"
```

Run the expected-failure invocations separately under `set -e`. The current
fixture produced **110 Process/RPC assertions with 28 failures** and **48 C
transport assertions with 2 failures** against that source. Its real published
Process methods remain unchanged; signature adapters only permit the new
fixture to invoke them. The two C failures report the absent image carrier and
transfer contract. That driver stops there, before the constructor companion,
so no constructor result is attributed to this published baseline.

A separate scratch regression variant preserves the entire current version-2
schema and header but replaces only the constructor's descriptor-snapshot and
extract-by-value block with the old index-extraction loop from `041e85e`. It is
not a published commit. With the identical driver, its C portion passes
**67/67**, while its actual-constructor companion reports **57 assertions with
6 failures**. This distinguishes a server constructor ownership regression from
client wire handling.

To recreate that narrowly defined variant, copy the current generator,
`include`, `internal-include` and `src/message.cpp` to a temporary source tree.
In the copied generator, replace the block starting at the comment
`Wire FD indices refer to the original ancillary vector` through the parameter
loop, ending before the constructor terminator, with the original loop:

```python
for param in call_parameters:
    param_name = param[0]
    if not is_fd(param):
        continue
    internal_header.write("\t\t\t_body." + param_name + " = requestMessage.extractDescriptorAtIndex(_body." + param_name + "); \\\n")
```

Retain the generator's tab indentation and Python string spelling when copying
the loop from the historical file. Run the current transport driver with that
temporary tree as argument two. The recorded corrected generator SHA256 is
`9f74f135b12ca1faf5bf096c1e204eabf6ff9ccebd4ee74538ade818d8792614`;
the scratch regression generator SHA256 is
`71c927b7b9db2e2c8c3271c8322103fa3d1bd626ddca65cfef8114475ebba41e`.

### Recorded results and history

On x86_64 Linux with Debian GCC/G++ 14.2.0-19, current source passes
**110/110 Process/RPC**, **67/67 generated C transport/shared-parser**, and
**57/57 generated constructor/real-Message assertions**, both ordinarily and
with AddressSanitizer/UndefinedBehaviorSanitizer. Leak detection was disabled
for those recorded sanitizer runs; no leak qualification is claimed.

A standalone CMake project rebuilt the eight adjacent Call factory cases, five
Message cases and `rpc_reply_fd`, then ran those fourteen registrations plus
the two exec registrations. **12/16 passed**, including both exec commands,
all eight Call cases, `rpc_reply_fd` and `message_credentials`. The four
remaining Message cases (`message_recv`, `message_recv_reuse`, `message_send`
and `message_direct_send`) failed their native socket prerequisite and printed
`bind: Bad file descriptor`. A direct native control established that this
executor denies `socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC)` with
`EPERM`, while `socketpair` succeeds. Those fixtures, their temporary-directory
wrapper, Message source and Message header were unchanged from the published
source. No test or environment restriction was weakened. These four local
prerequisite failures remain a limit of the regression run; the prior exact
protocol-1 candidate's full CI passed its 142 host registrations, and the
protocol-2 candidate still requires its own complete CI result.

The earlier protocol-1 fixture passed 79/79 and 46/46. Its pre-protocol
`4c6c93b349caae7735fd8b05c3daeb99193137f8` comparison produced 51 Process/RPC
assertions with 21 failures and 37 transport assertions with 7 failures. Those
are historical fixture counts and must not be substituted for the current
protocol-2 baseline results. Counts denote failed assertions, not independent
root causes.

### Compile-only linker flag correction

The [fifteenth integration run](https://github.com/burdettadam/darling/actions/runs/46986463633/job/143841433208)
completed all 67 generated C transport/shared-parser assertions, then Clang++
rejected the constructor companion's compile-only `message.cpp` command. The
shared C++ argument list included `-Wl,--wrap=close`, so `-Werror` made its unused
linker-input diagnostic fatal. No constructor assertion ran in that CI job.

The driver now supplies `--wrap=close` only on the final constructor-test link.
The compile-only command retains its warning/error flags, and the final binary
retains the same native `close` wrapper and its ownership/count assertions.
There is no production, generator, fixture-body or acceptance change.

The unchanged driver at `890d3afa2d65f13e408395e79b7725bc048bfb78`
reproduced the exact failure with available native Debian Clang/Clang++ 19.1.7.
Both compiler pairs were then checked with the corrected driver:

| Native compiler pair | Original driver | Corrected driver |
|---|---|---|
| GCC/G++ 14.2.0 | 67 C and 57 constructor assertions passed | 67 C and 57 constructor assertions passed |
| Clang/Clang++ 19.1.7 | 67 C assertions passed; compile-only linker-input error; exit 1 | 67 C and 57 constructor assertions passed |

These are ordinary native runs. The earlier sanitizer results above remain
their separately recorded evidence; no new sanitizer result is attributed to
this driver-only correction.

From this component checkout, select the installed native compiler executables
with `CLANG_CC` and `CLANG_CXX` when they are not named `clang` and `clang++`:

```sh
sh tests/run-exec-protocol-transport.sh cc "$PWD" c++
sh tests/run-exec-protocol-transport.sh "${CLANG_CC:-clang}" "$PWD" "${CLANG_CXX:-clang++}"

# Reproduce the original driver without moving the checkout.
transport_baseline=$(mktemp -d)
trap 'rm -rf "$transport_baseline"' EXIT HUP INT TERM
git archive 890d3afa2d65f13e408395e79b7725bc048bfb78 \
    scripts/generate-rpc-wrappers.py include internal-include src/message.cpp \
    tests/host tests/run-exec-protocol-transport.sh | tar -x -C "$transport_baseline"
transport_status=0
sh "$transport_baseline/tests/run-exec-protocol-transport.sh" \
    "${CLANG_CC:-clang}" "$transport_baseline" "${CLANG_CXX:-clang++}" || transport_status=$?
test "$transport_status" -eq 1
```

## Remaining integration evidence

Loader and XNU caller controls exercise their own actual source. These controls
remain separate from a complete managed-image run. Matched installed components,
returning native-exec failure after checkout, independent public-state
observations, concurrent credential-source generation handling and trusted
executable ownership retain their own integration requirements. Pinning a
readable object does not freeze its bytes or resolve authoritative guest
ownership. No privilege-bearing candidate or saved-ID proof follows merely
from invoking the existing ordinary implementation at completion.

All controls use project/public interfaces and independently written adapters.
No Apple implementation or binary instruction inspection is involved.
