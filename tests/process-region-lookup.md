# Memory region lookup of an unmapped address

Host-only test, no darlingserver build needed. From the repository root:

```sh
tests/run-host.sh process_region_lookup   # a lookup of an address no region covers reads no maps text
```

A caller that walks a task's regions (`mach_vm_region` and its relatives) asks for the address where the
previous region ended, which is often in a hole. The lookup must be answered by PROCMAP_QUERY alone: reading the
`/proc/<pid>/maps` text to confirm "not mapped" costs time in proportion to the number of mappings, and the
server's call loop waits for it.

The test cuts `Process::_queryRegion()` and `Process::memoryRegionInfo()` out of `src/process.cpp`
(`tests/host/extract-static.sh`), with the maps helpers they call, and runs them against a stand-in `Process` that
looks up the test process itself, after it maps thousands of regions separated by holes. It checks that
mapped addresses are reported with their region's start and size, that holes are EFAULT, and, from `rchar` in
`/proc/self/io`, that 400 hole lookups read no maps text. It then marks PROCMAP_QUERY unsupported and checks that
the text still answers (found and not found), and that an address in the top half of the address space, where
the x86_64 gate area lives and PROCMAP_QUERY reports nothing, is still looked up in the text.

It prints the time per hole lookup (about 2 us with 8000 mappings; reading the maps text took about 4250 us).

Kernels before Linux 6.11 have no PROCMAP_QUERY: the test prints SKIP there. Without `/proc/self/io` the byte
count is skipped.

## Retained memory submissions

The same fixture extracts all four memory consumers, `_selectBlockingImageWork`,
`_blockingImageWorkCurrentLocked`, `_queryRegion` and `_scanSmaps` unchanged. The
Thread adapter uses the real `BlockingSubmission`, completion/control objects,
domain enrollment and idle-domain sealing around synchronous execution. Process
identity, exec state and the outgoing S2C Thread are explicit models. Native
mapping/residency queries read this test process's actual procfs files; outgoing
protection calls are recorded and do not change its mappings.

Each consumer is refused after selection with the target still current, dead,
pending an exec, awaiting active replacement, or changed in image, exec sequence
or identity. A combined dead/stale case pins death precedence. These controls
drop the external Process owner and observe the retained callable and target
under the refusal recheck's native shared lock. They require no callback
invocation, no partial output publication, no S2C call, no retained-work leak and
destruction outside the lock. The contracts remain distinct:

| Consumer | Invalid selection after refused submission |
| --- | --- |
| Residency | `false`, leaving both caller page counts unchanged |
| Region info | `ESRCH` for death; otherwise `EFAULT`, before returning info |
| Next region | `ESRCH` for death; otherwise unavailable `0` |
| Preserve-executable protection scan | `ESRCH` for death; otherwise `EFAULT`, without any S2C call |

For a still-current selection, the existing sealed-domain compatibility
exception remains observable after rechecking with retained owners. Neither
`false` nor `0` establishes absence of resident pages or memory regions. The
existing accepted-work controls continue to check explicit cancellation versus
lifecycle retirement, native/text results and exact executable spans. Additional
controls preserve accepted-work death handling and exceptions injected at the
adapter's submission and worker seams. Completed ownership and Process locks
must be released before recorded S2C calls. `src/server.cpp` and its distinct
C-hook exception boundaries are not modified by this change.

The refusal controls run even when the host lacks PROCMAP_QUERY; the later
native ioctl/performance and executable-span controls retain their existing
kernel-dependent skip. This does not exercise a real RPC microthread, discard or
suspend a stack, deliver an S2C mutation, or qualify startup/privileged authority.
Worker-seam exception injection is a model of propagation, not a native query
failure. Domain-counter exhaustion is not induced here; the retained owner's
existing conversion preserves that compatibility exception as well.

To compare the same test with a frozen pre-change production source:

```sh
SANITIZE=undefined PROCESS_REGION_LOOKUP_SOURCE=/absolute/path/to/before/process.cpp \
    tests/run-host.sh process_region_lookup
SANITIZE=undefined tests/run-host.sh process_region_lookup
```

This comparison uses the established CI UBSan lane. The default host run uses
ASan/UBSan, whose allocator can change its own VMAs during the fixture and
invalidate comparisons with the earlier whole-address-space snapshot. The
snapshot assertions remain intact. The same fixture is registered as
`darlingserver_process_region_lookup` in CTest with a 50-second timeout; its own
45-second alarm also bounds direct execution. No additional packages are needed.

Provenance: AI-assisted changes from this repository's existing ownership and
memory-query contracts and test helpers. No external implementation, restricted
Apple material or application-specific behavior informed the change.
