# Server-owned supplementary groups

This component completes permission and buffer handling for the existing group
RPC. It uses the existing `Process::_groups` storage and task credential lock.
The matched XNU adapter must also be selected; it removes cached groups and
encodes an empty SET explicitly. Neither component changes native host IDs or
grants access to native-host files.

## Public contract and provenance

Apple's public [getgroups(2) manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getgroups.2.html)
defines a count-only query with capacity zero, the current group list for a
successful copy, and `EINVAL` for a nonzero buffer too small for that list.
The [setgroups(2) manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setgroups.2.html)
limits the list to `NGROUPS_MAX`, requires superuser privilege, and documents
`EINVAL`, `EPERM` and `EFAULT`. `DSERVER_GROUPS_MAX` is 16, matching the public
Darwin SDK `bsd/sys/syslimits.h`; the XNU adapter statically checks the match.
The count bound is checked again by the server and by its internal setter.

The implementation and fixtures were written from those public contracts and
the existing Darling RPC, Process and credential interfaces. No restricted
Apple source, disassembly, external implementation or distinctive external
fixture was copied. This work does not implement undocumented saved-ID rules
or assert a supplementary-group-only `issetugid` rule.

## Existing wire format

The group call number, field widths and reply layout are unchanged. The request
fields now have one unambiguous operation each:

| Request | Meaning |
| --- | --- |
| `new_groups == 0`, `new_group_count == 0` | GET; capacity zero returns only the count |
| `new_groups != 0`, `new_group_count <= 16` | SET; a zero count clears the list without reading the address |
| SET with either old-list field nonzero | Invalid combined operation, `EINVAL` |
| Null new-list address with a nonzero count | Invalid request, `EINVAL` |

The client uses a private non-null marker for an empty SET. No dummy group is
inserted. Nonzero GET capacity must fit the public signed count range and must
accommodate the full snapshot. Copying never truncates the list. A successful
GET writes only the entries actually returned, leaving spare capacity alone.

Copy failures propagate the memory helper's actual errno. In particular, the
separate complete-byte-count fix at
`2a7964accae6aa0f5313def463c1f79ba9bc3325` is a required integration dependency:
the old memory helper could report a positive short transfer as success. This
branch does not duplicate that fix. Failed SET copy-in publishes no list;
failed GET copy-out may already have changed a prefix of the caller's buffer.
There is no rollback or atomic memory-copy promise.

## Permission and serialization

`Process::setGroups` receives an already allocated, bounded vector. It retains
the currently selected task under the exclusive Process lock and attempts that
task's credential lock without blocking. If the task lock is busy, it releases
the Process lock before waiting, then reselects and retries. Exec replacement,
credential changes and process death can therefore proceed while it waits.

With both locks held, it reads the authoritative effective UID using the
existing locked credential operation. Only effective UID zero authorizes a
change. A zero real UID, saved UID, or group ID is insufficient. The prepared
list is swapped into `Process::_groups` before either lock is released. A
concurrent permanent privilege drop cannot slip between authorization and
publication, and a replacement task's privilege is rechecked after contention.
The old vector storage and retained task are released outside the Process lock.

GET copies the current list under the existing shared Process lock. Concurrent
queries observe complete old or new lists. This is a supplementary-group
snapshot only, not a combined snapshot of groups, IDs, tokens and exec state.
The separate fork snapshot foundation supplies such capture under both locks,
but its pre-host-fork activation and registration protocol remain unfinished.
These host tests also do not establish cancellation or originating-image
generation binding for an old RPC during real exec. Set-ID exec integration
must prove that an old image cannot apply a pending request using a newly
elevated replacement's authority.

## Reusable tests

`darlingserver_supplementary_groups` is registered with CTest and runs the
existing Process credential fixture in `groups` mode. The fixture compiles the
actual group RPC and Process methods, generated wire declarations, and actual
task credential implementation. Pthread task locks, copy operations and task
replacement are fixture dependencies; it does not execute a guest or the
native `process_vm_*` transport.

The 41 group assertions cover raw calls that bypass the client, zero clearing,
the exact maximum, high unsigned group IDs, short and oversized requests,
untouched spare capacity, independent real/effective/saved-UID permission
cases, copy failures, current-task loss, death, privilege drops, privileged and
unprivileged replacement, commit-before-unlock ordering, concurrent list
replacement/query, and retained-task lifetime. A timeout bounds locking
regressions. CTest preserves the program's exit code and does not use a success
regular expression to override nonzero exits.

The original credential, legacy RPC and taint-query modes remain independent:

```sh
ASAN_OPTIONS=detect_leaks=0 tests/run-host.sh supplementary_groups
ASAN_OPTIONS=detect_leaks=0 tests/run-host.sh process_credentials
ASAN_OPTIONS=detect_leaks=0 tests/run-host.sh legacy_uidgid
ASAN_OPTIONS=detect_leaks=0 tests/run-host.sh credential_taint_query
```

The sanitizer runner uses ASan and UBSan. Disabling LeakSanitizer is necessary
in the current executor and is not a claim of leak-freedom. Host fixture results
do not qualify guest memory transport, fork-time inheritance, set-ID exec,
filesystem enforcement, PAM, or replacement of sudo.

### Review verification, December 1, 2026

The checkpoint first compiled and passed its existing 28 group assertions.
The expanded suite and all three original modes then passed under ASan/UBSan
with GCC 14.2.0. CMake and CTest 3.13.2 configured, built, discovered and passed
the same four modes together:

| Mode | Assertions | Failed assertions |
| --- | ---: | ---: |
| Supplementary groups | 41 | 0 |
| Process credentials | 14 | 0 |
| Legacy UID/GID RPC | 31 | 0 |
| Credential taint query | 23 | 0 |

A deliberately modified temporary copy that authorized every group mutation
returned exit status 1 with 5 failed assertions out of 41. It exposed real/saved
root confusion, raw group-zero and empty-list privilege bypasses, and the
privilege-drop/replacement races. Those failures are retained as negative
control evidence; the temporary bypass is not part of the source tree.

## Integration gates still required

Compose this component with the matched XNU adapter and the separate complete
memory-transfer and error-aware identity-reader changes. Rebuild the full
source-coherent CLI and install normally before running guest tests. Preserve
fresh-prefix startup, launchd ownership checks, the ordinary IPC suite, all
credential and filesystem failures, and bounded shutdown/no-survivor checks.

Guest tests must cover ordinary `EPERM`, empty and nonempty privileged SET,
count-only and exact/short GET, inaccessible and partly inaccessible buffers,
fresh reads after other-thread changes, ordinary fork/exec retention, and the
native-host boundary. Root-only tests need legitimate guest-root setup; the
old permissive sudo shim is not qualification. The fork reservation foundation
does not yet establish the instant-of-fork credential state. Passing these host
fixtures cannot waive those gates.
