# Native credential transition for a protected generation

`StartupProtectedGeneration::captureAndDrop` is a dormant startup factory. It
joins native credential preparation, private generation capture and the final
ordinary-identity handoff in one transaction. The normal server still supplies
an empty startup slot; no selector, CLI option, environment variable, guest
filesystem route or production activation is introduced.

The caller must be trusted, single-threaded native-root startup in the parent
after the guest clone. It supplies an absolute native generation path, an
independently trusted generation identifier and manifest digest, the intended
ordinary native UID/GID, and the exact supplementary-group set. The group set
is sorted, duplicate-free and bounded to Linux's 65,536-group limit. This is
host identity policy; it never supplies guest ownership metadata.

## Why the credential changes precede capture

Linux resets dumpability when effective or filesystem IDs change. Setting
`PR_SET_DUMPABLE` after such a change while private image descriptors are
already present cannot prove that they were continuously protected. Sampling
the global `suid_dumpable` setting before and after the change has the same
interval problem if a privileged actor changes it between observations.

The new factory avoids depending on that global setting:

1. It checks actual root real/effective/saved/filesystem IDs, non-dumpability,
   zero securebits, the required native capabilities, actual procfs and a
   single native thread. It observes the complete identity maps and the
   PID-1 user-namespace relationship using the existing reader predicates.
   Only namespace witnesses are retained at this point; no generation source
   is opened.
2. It blocks signals and repeats the empty-owner, native identity/capability,
   single-thread and namespace checks before any credential mutation. An
   error at this stage restores the original signal mask before returning.
3. It installs the requested supplementary groups and final real/effective/
   saved GID, then sets the effective UID to the final ordinary UID while
   retaining real and saved UID zero. This also establishes the final filesystem
   IDs. Any dumpability reset occurs before the source has been opened.
4. It reduces the effective and permitted capability sets to exactly
   `CAP_DAC_READ_SEARCH | CAP_SYS_ADMIN`, with an empty inheritable set. The
   former permits reading private root-owned input. The latter permits the
   existing `statmount` observations that reject idmapped mounts. This is not
   a claim that `CAP_SYS_ADMIN` is a read-only capability: the factory executes
   only its fixed capture and observation operations, with no caller callback.
5. While the process still owns no protected generation, it sets dumpability
   to zero. The prepared identity, filesystem IDs, exact capabilities, groups,
   PID, namespaces and single-thread condition are checked before source open.
6. It opens and validates the complete generation using the existing physical
   ancestor, root ownership, native mode, ext-family, unmapped mount, schema,
   topology and digest checks. It compares its own namespace observations to
   the witnesses captured as root, rather than trying to reopen PID 1's
   namespace with an ordinary effective UID. There is no `CAP_SYS_PTRACE`
   addition and no weakening of the initial namespace proof.
7. It rechecks the prepared state, then sets real and saved UID to the already
   current effective UID. Effective and filesystem UID do not change in this
   step. Under the admitted zero-securebits policy, losing the last root UID
   clears effective, permitted and ambient capabilities. An explicit empty
   `capset` also clears inheritable capabilities. Final exact IDs, filesystem
   IDs, groups, capabilities, securebits, PID, namespaces and existing
   non-dumpability are checked before handoff.

There is no `PR_SET_DUMPABLE` after capture. The capsule is never exposed under
the transitional identity. Its public retained-observation/read methods still
require final ordinary identity and zero capabilities, so they cannot be used
during capture. Production activation remains `EOPNOTSUPP`.

## Ownership and failures

The transitional capture implementation and its operation adapter are private
to the factory. There is no public intermediate identity permit, callback,
native descriptor, or conversion from development input. The source path and
expected ID/digest are validated before native mutation. The factory refuses
an already populated output or any existing managed protected capture.

A lifetime counter covers complete and in-progress `ProtectedGeneration`
contents. Its guard is destroyed after the retained source descriptors,
namespace witnesses and parsed input, so an empty count cannot precede their
retirement. It tracks this component's owners only; it is **not** an inventory
of arbitrary descriptors or privileged information already held by the caller.
Trusted startup must establish that no such input is carried into the
preparation phase. The path-based API prevents the factory itself from accepting
a source descriptor opened before preparation.

Preflight failures return negative errno without changing native IDs. Once the
first mutating call is attempted, every error is terminal, including allocation
failure or another exception. The candidate is retired before `_exit(EX_OSERR)`;
the caller cannot retry through the legacy privilege-drop path. A final handoff
error or exception also retires both local and partially assigned output owners
and terminates. The original signal mask is restored only after final
confinement checks. A failure to restore it is terminal.

The caller and any previously installed signal handlers remain trusted. They
must not fork, export retained references, change credentials/namespaces or
make the process dumpable during or after the transaction. Blocking signals
protects the transition's sequencing; restoring a mask does not sandbox the
handlers it enables. The current live startup path is unchanged and does not
call this factory. A future integration must place it after the guest clone,
before worker creation, and supply a separately reviewed trusted selector.

The older `prepare` method remains a current-state ownership handoff, not proof
of continuous protection across an arbitrary earlier credential transition.
Only the new complete factory implements the ordering described here. This
does not attest an arbitrary host or hostile native-root administrator, prove
complete installation policy, or associate the generation with the mounted
legacy lower.

## Focused controls and their limits

Run the actual orchestration with its explicit native-state model:

```sh
sh tests/run-native-generation-transition.sh clang++
```

The 45 controls cover success with modeled dumpability resets of 0, 1 and 2,
and errors, allocation exceptions and unexpected exceptions at every one of
the 14 preflight/mutation/handoff-order boundaries. The model owns a real
close-on-exec `/dev/null` descriptor to check retirement. It does not substitute
a fake kernel observation into the production adapter and cannot produce a
protected capsule. Model success is not native-root capture evidence.

The existing protected-reader driver adds actual ordinary-host controls for
preflight refusal before any source or proc open; unchanged native IDs,
dumpability and signal mask after refusal; invalid path and group policies;
same-ID syscalls with empty capabilities preserving non-dumpability; and
actual procfs single-thread admission/refusal while an additional thread is
alive. Live-thread refusal is immediate; after joining the fixture thread,
the test waits at most 250 ms for its procfs task entry to retire before
requiring single-thread admission again. Its actual ordinary publisher and shared-reader controls remain in the
same focused test. The existing startup ownership controls cover the final
move-only handoff with an explicitly modeled capsule.

Successful native-root preparation, reading an actual protected ext-family
publication with the required mount observation support, and the real
root-real/saved-to-ordinary transition still require qualification on a
supported native environment. These local controls do not claim that run,
guest execution, full-image descriptor capacity or unchanged sudo acceptance.

## Public contracts and provenance

This implementation was written from the project's existing reader and the
Linux user-space contracts below. It contains no external implementation code,
restricted Apple material or application-specific behavior.

- [PR_SET_DUMPABLE](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html):
  reset conditions and non-dumpability.
- [setresuid/setresgid](https://man7.org/linux/man-pages/man2/setresuid.2.html):
  permitted saved/real/effective transitions and filesystem-ID assignment.
- [capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html):
  capability meanings, zero-to-nonzero UID fixups, ambient/inheritable
  relationships, and securebits.
- [capget/capset](https://man7.org/linux/man-pages/man2/capset.2.html):
  explicit per-thread capability sets.
- [getgroups/setgroups](https://man7.org/linux/man-pages/man2/getgroups.2.html):
  supplementary-group operations and the Linux group-count bound.
- [statmount](https://man7.org/linux/man-pages/man2/statmount.2.html):
  mount observations and their capability requirement.
- [proc PID descriptors](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html)
  and [ptrace](https://man7.org/linux/man-pages/man2/ptrace.2.html):
  descriptor access checks and the effective/filesystem identity distinction.
- [pthread_join](https://man7.org/linux/man-pages/man3/pthread_join.3.html) and
  [proc task entries](https://man7.org/linux/man-pages/man5/proc_pid_task.5.html):
  thread termination and the separate observable native task inventory.
