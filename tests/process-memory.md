# Complete process-memory transfers

`Process::readMemory` and `writeMemory` return a boolean rather than a byte
count. Their callers consume complete objects or explicitly sized buffers:
RPC replies, group arrays, configuration and identity structures, paths, UUIDs,
code-signing buffers, kqueue state and thread flags. The duct-tape hooks also
return only a boolean. Callers that intentionally limit a path calculate the
length before invoking the helper. No caller resumes from a partial byte count.

Linux can return a positive short byte count when a remote range crosses an
inaccessible page. The helper now reports `false` and positive `EFAULT` in that
case, while preserving native errno for a negative syscall return. Full-length
and zero-length transfers retain their existing success behavior. This does not
make the transfer atomic: a failed read or write may have copied a prefix, and
the helper does not roll it back.

`tests/run-host.sh process_memory` compiles the actual three helper functions
using the existing source extractor and logger fixture. It exercises real
`process_vm_readv`/`process_vm_writev` calls on private host mappings, including
an inaccessible second page, full transfers, positive short transfers,
zero-length calls, absent error pointers and the existing dead-process path.
The same case is discoverable as `darlingserver_process_memory` in CTest.
It changes no host credentials or other process's mappings.
The host must permit these syscalls even against the calling process. A sandbox
that rejects them with `EPERM` cannot qualify this regression; the test retains
that failure instead of substituting a simulated copy or reporting a skip.

Provenance: the Linux man-pages project's public
[`process_vm_readv(2)` manual](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html)
documents the byte-count return and non-atomic partial transfers. The regression
is independently written and reuses this repository's existing test helpers;
no external implementation or fixture was copied.
