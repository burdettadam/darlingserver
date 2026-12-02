# Received RPC descriptor ownership

This component repairs ownership of descriptors received by the existing
generated RPC client. It adds no fork RPC, reservation activation or CLOEXEC
receive mode. Public descriptor flags remain unchanged.

## Ownership and validation

At baseline `8c56af43dcbd83b88e25368744043c5ca3af6016`, an out-of-range reply
index was rejected and its descriptors closed. Other malformed replies and
forwarded interrupt replies could leak descriptors. Duplicate reply indices
could transfer or close one descriptor twice while leaving another unclaimed.

The repaired wrapper builds a separate inventory after a **nonnegative** receive
hook result, including a zero-byte datagram. Its ancillary walk is bounded by
the returned control length and the original buffer capacity. It copies headers
and integers with `memcpy`, records each unique descriptor number once, and
sizes the inventory from the control buffer rather than the expected reply
count. On the tested Linux x86_64 host, `CMSG_SPACE(sizeof(int))` can receive two
descriptor integers because of padding.

A negative receive or EINTR gives no ownership of the old control bytes. The
buffer previously held caller-owned outgoing descriptors. The XNU hook can also
consume and close an S2C descriptor, then return a later error with stale bytes
naming a now-reused FD number. These returns never trigger inventory or cleanup.

The client protocol accepts no ancillary data, or one complete SCM_RIGHTS
header. Current client sockets do not enable ancillary credential reception;
the server listener's separate credential handling is unchanged. Truncated
data/control, extra descriptors and invalid mappings are rejected. With valid
control, wrong reply numbers and full lengths retain their communication-error
status. Every present index must be in range, unique and account for exactly
the received descriptors before any output assignment or NULL-output closure.

Historical negative-as-absent indices remain accepted, including a negative
value other than minus one with no descriptor and packed `[-1, 0]` mappings.
A valid reply preserves its server status, including a nonzero status with a
valid descriptor. Non-NULL outputs take ownership; all other inventory entries
are closed once. For existing atomic wrappers, validation, transfer and cleanup
finish before `atomic_end` restores the prior mask. The mask and interruptible
call policy are unchanged.

Native Linux supplies structurally valid ancillary headers. Impossible
synthetic hook metadata is rejected without guessing FD values from unreachable
or non-rights bytes. Descriptors in earlier reachable, validated rights blocks
are released, but this does not claim recovery of descriptors hidden behind a
corrupt hook's impossible length or incomplete rights payload.

## Borrowed push-back messages

`PUSH_UNKNOWN_REPLIES` now validates a complete known reply, its descriptor
mapping and single-rights ancillary shape before calling the push hook. Unknown
numbers cannot establish a layout and are rejected. The hook borrows the
message while forwarding it; the wrapper closes its original descriptors after
the hook returns, then restores control capacity before receiving again.
Kernel-held queued SCM_RIGHTS references preserve the forwarded ownership.

XNU's synchronization-pipe acknowledgement, S2C dispatcher and their lifetime
rules are unchanged. No cleanup is attempted on their negative hook returns.

## Host evidence

Run `tests/run-rpc-reply-fd.sh`, or CTest `darlingserver_rpc_reply_fd`. The script
accepts another source root, allowing the same appended fixture to exercise the
original generator. All original index, queue-refusal and ordinary-Mach-fallback
assertions remain present.

The fixture uses real Linux socketpairs, pipes, sendmsg and recvmsg. A native
receive observer records actually installed descriptors before generated
validation. A close observer checks exact-once cleanup before unmasking. Tests
also preserve outgoing descriptors and deliberately reused stale FD numbers
across errors and EINTR. Forwarding is a model using real sendmsg and queued
kernel references, not execution of XNU's acknowledgement wait. Synthetic
metadata tests check bounds and refusal to invent ownership; they do not claim
that native Linux produces malformed headers.

| Source | Same appended fixture outcome |
|---|---|
| Original `8c56af43` generator | Exit 1; 113 of 151 checks pass, with 38 failures retained. |
| Ownership repair | Exit 0; 148 of 148 checks pass with ASan and UBSan. |

The baseline performs three additional in-hook liveness checks because it
incorrectly forwards three invalid replies. The candidate rejects those replies
before invoking the hook, accounting for the different executed-check totals.

CMake 3.13.2 configures and builds the existing target with sanitizers; the
selected CTest passes with a 20-second timeout. The generated client also
compiles with the actual debugger provider. The paired XNU hook and generated
client compile to source-SDK Mach-O x86_64 objects. These are host/compile
results, not guest qualification.

The original and repaired generators produce byte-for-byte identical public
and internal headers: RPC numbers, wire layouts, signatures and server packing
are unchanged. Providers must define the new `DSERVER_RPC_HOOKS_MSG_TRUNC` and
`DSERVER_RPC_HOOKS_MSG_CTRUNC` constants; XNU supplies the Linux equivalents.
The matching [XNU provider component](https://github.com/burdettadam/darling-xnu/commit/0ad86bde13f5dad1e2f206be48f75a502f030c3a)
is published separately at `0ad86bde13f5dad1e2f206be48f75a502f030c3a`.

Local runs use `ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1`
because ptrace prevents LeakSanitizer's exit check. ASan/UBSan stay enabled.
The initial fixture compile using a hidden SCM_CREDENTIALS macro and the initial
unsupported CMake build-option invocation are retained separately; corrected
runs use the same production behavior and unchanged assertions.

## Remaining work and provenance

This repair does not qualify private fork authority or sudo replacement.
Atomic CLOEXEC receipt, nested receipt of private replies, unexpected S2C
descriptors, push acknowledgement/lifetime behavior and fork registration remain
separate work. The later
[fork activation design](https://github.com/burdettadam/darlingserver/blob/5d09c138fb3cea84988f7ffeeaa805a91142d354/tests/fork-activation-design.md)
is the activation reference, including exclusion of credential mutations through
the actual native fork boundary, authenticated registration and sender lifetime,
and per-reservation completion. The earlier reservation primitive alone does
not establish those properties.

Sources are the existing generated protocol and public Linux
[recvmsg](https://man7.org/linux/man-pages/man2/recvmsg.2.html) and
[unix](https://man7.org/linux/man-pages/man7/unix.7.html) contracts. Linux closes
excess rights discarded during ancillary truncation; the wrapper owns the rights
actually delivered into its buffer. No external implementation, restricted
Apple source, new dependency or saved-ID observation was used.
