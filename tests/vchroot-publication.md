# Transactional vchroot publication

This bounded repair makes a `Process` vchroot descriptor and its cached path one
publication. It also gives the incoming vchroot RPC descriptor one owner at each
step, and makes a path reply use one captured path for both its bytes and full
length. It does not activate filesystem ownership, a filesystem RPC service,
trusted-lower provenance, or persistent metadata.

## Failure and ownership contract

Previously `setVchrootDirectory` replaced `_vchrootDescriptor` before allocating
its temporary buffer, calling `readlink`, and constructing the cached path. A
failure could therefore leave a new descriptor paired with the old path. The
raw buffer also leaked on readlink or string-allocation failures. Meanwhile the
RPC retained its raw descriptor slot until the setter returned: on failure the
generated call destructor and a retained `FD` could both close the same number.
If that number was reused, later `Process` cleanup could close an unrelated file.

The RPC now first constructs its shared `FD`. If that allocation fails, its
generated destructor remains the sole owner of the incoming descriptor. Once
construction succeeds, the raw slot is set to `-1` before calling the fallible
setter. From then on the shared `FD` owns cleanup, including rejected candidates.

The setter prepares the temporary buffer, descriptor path, and candidate cached
path before acquiring the `Process` write lock. A `unique_ptr<char[]>` owns the
temporary buffer. After preparation succeeds, `shared_ptr::swap` and
`string::swap` publish the two fields while holding the existing lock; these
swaps do not allocate or throw. Old state is released after unlocking. A reader
that already retained the former shared descriptor keeps it alive until that
reference is released. Readers can continue to observe the old pair during
preparation, and a preparation failure leaves that pair intact.

`VchrootPath::processCall` now takes one `vchrootPath()` snapshot. Previously a
root change between two getter calls could produce bytes from one root and the
full length of another. The same captured string now supplies both values.

Existing public behavior is retained: readlink failures map to their negative
native errno, missing Thread/Process returns `-ESRCH`, and non-system exceptions
in the vchroot setter RPC retain the existing `INT_MIN` mapping. Path truncation
to the caller's buffer, the terminating NUL, write-memory errors, and the
zero-sized request's zero-length/no-write result are unchanged. The setter's
existing 4096-byte temporary allocation and 4095-byte readlink bound are also
retained, including its existing truncation behavior. This patch does not add
path-length, object-type, or descriptor-validity policy.

## Actual-source native controls

Run from the darlingserver component root:

```sh
sh tests/run-vchroot-publication.sh c++
```

The driver extracts the complete production setter, getter, and two RPC methods.
It includes the actual `FD` utility implementation and the actual vchroot
destructor produced by the RPC generator. Host shells provide the fields and
Thread/reply/write-memory interfaces needed to execute those methods. Native
directory descriptors, `/proc/self/fd` readlink, close, and descriptor-number
reuse are real operating-system operations. The fixture does not run a server,
send SCM_RIGHTS messages, or validate guest execution or remote memory copying.

The controls cover successful replacement and final close, native readlink
failure, the actual invalid-descriptor readlink error, failure at each observed
preparation allocation, retry, unavailable Thread/Process cleanup, descriptor
reuse after rejection, and a reader-held former descriptor. They count live
4096-byte temporary allocations and closes of the candidate descriptor number.
The readlink-failure adapter redirects one call to `/proc/self/fd/-1`, keeping the
candidate open so its cleanup can be tested independently. The invalid-descriptor
control uses the real `-1` descriptor without that redirection.

A native writer is paused after readlink to verify that readers can retain the
old pair while the candidate is being prepared. A separate deterministic
interleaving schedules publication immediately after the actual getter returns,
so the old two-getter path RPC fails its bytes/full-length consistency control.
Truncated, zero-sized, inaccessible, and missing-Process path requests retain
their existing behavior. The fixture bounds execution with a 20-second alarm
and uses two-second readiness deadlines. Required native prerequisites that are
unavailable produce `BLOCKED` and a nonzero result, not a pass.

Compilation retains `-Wall -Wextra -Werror`. Local diagnostic guards cover only
the generated header's existing unused/attribute helper warnings and the
historical catch-by-value warning when extracting the baseline RPC body. The
repaired RPC catches `system_error` by const reference. No ownership, allocation,
or consistency warning is disabled.

## Reproduce the pinned before/after comparison

The same current fixture can extract the two historical production source files
without moving the checkout or changing branch refs:

```sh
baseline=$(mktemp -d)
mkdir -p "$baseline/src"
git show 9d3d3f866eef9b84ac7983d59a15b4f8c25f1ce1:src/process.cpp > "$baseline/src/process.cpp"
git show 9d3d3f866eef9b84ac7983d59a15b4f8c25f1ce1:src/call.cpp > "$baseline/src/call.cpp"
baseline_status=0
sh tests/run-vchroot-publication.sh c++ "$baseline" || baseline_status=$?
rm -rf "$baseline"
test "$baseline_status" -eq 1
sh tests/run-vchroot-publication.sh c++
```

The generator and FD implementation are unchanged from that baseline. With
native GCC 14.2.0, the original implementation produced **50 checks, 18 failures**;
the repair produced **50 checks, 0 failures**. The baseline failures include
partial publication, leaked temporary buffers, duplicate descriptor ownership
that closes a reused number, preparation blocking readers, and path bytes/full
length from different publications. Three allocation failures were injected
before the sweep reached a successful call in each run.

AddressSanitizer and UndefinedBehaviorSanitizer also produced **50 checks,
0 failures** using:

```sh
VCHROOT_PUBLICATION_SANITIZE=1 ASAN_OPTIONS=detect_leaks=0 \
    sh tests/run-vchroot-publication.sh c++
```

LeakSanitizer is disabled for this executor; the explicit temporary-buffer and
descriptor ownership controls remain active. These results qualify the native
transaction/observation repair, not full runtime filesystem authority. The
required CTest case is `darlingserver_vchroot_publication`, with a 30-second
timeout and explicit failure on `FAIL` or `BLOCKED` output.
