# Acknowledged managed-exec cancellation

Protocol 3 adds production `exec_cancel` handling for a managed native exec
that returns to its old image. It closes the interval in which the caller had
written a cancellation byte but the server's asynchronous monitor had not yet
retired the prepared checkout. The listener remains a fallback. This is an
internal lifecycle operation, not a status query added for a test.

## Acknowledgement contract

The ordinary authenticated RPC envelope selects the calling thread and its
current Process. The request supplies the same immutable Process incarnation
and non-reused attempt number returned by Checkout. Any authenticated thread
in that Process can send it, because native exec can fail in a worker thread.
The supplied incarnation never selects a different Process.

`Process::cancelExecCheckout` validates and extracts the pending entry under
the existing Process lock. Its extracted owner is released after unlocking and
before the handler replies. Another in-flight operation may hold a separate
reference to the same image; acknowledgement does not assert closure of every
underlying descriptor. A concurrent replacement verification must revalidate
the pending entry before it can select that attempt.

| State | Result and effect |
|---|---|
| Live matching Process, pending issued attempt | Remove exactly that entry and return success. |
| Same issued ID already retired by its pipe callback or a previous request | Return success; do not alter other attempts. |
| Same issued ID belongs to an older replaced image | Return success only for absence from the pending set; never restore the old image or credentials. |
| Requested attempt is the active native replacement | `EBUSY`; keep the active task, source and completion state. |
| Zero incarnation or attempt | `EINVAL`; no mutation. |
| Wrong Process incarnation or dead/missing Process | `ESRCH`; no mutation. |
| Attempt greater than the last successfully issued number | `ESTALE`; no mutation. |

Success narrowly means that the exact issued ID is absent from pending state.
It does not independently establish native exec failure, cancellation delivery,
credential values, guest execution or the absence of other pending attempts.
Attempt numbers are not reused, and allocation failure does not advance the
sequence. A stale request therefore cannot remove a new operation with the
same numeric identity.

The new RPC is appended to the generated call list. Protocol version 3 is
advertised through the existing `mldr_path` negotiation. Matched server, XNU
and loader components, followed by prefix restart, remain required. Versions
1 and 2 cannot silently select the version-3 caller contract.

## Returning caller behavior

The XNU caller notifies its listener and closes its owned references before
requesting acknowledgement. It preserves the original native error across
server refusal, interruption and transport failure. A failed Checkout reply
or incomplete operation tuple cannot manufacture a cancellation identity and
continues to rely on its listener. Native non-managed exec retains its existing
listener route without this RPC.

The same batch restores the native caller's saved signal mask after a returned
failure. It uses `SIG_SETMASK`, preserving bits that were already blocked,
rather than unconditionally unblocking the two temporary exec signals. If
restoration fails, the original error and pipe fallback remain; no synchronous
cancellation is attempted under the remaining temporary block.

A borrowed close-on-exec lifetime writer is no longer modified. The caller
passes an owned inheritable duplicate in the private lifetime carrier and
closes that duplicate if exec returns. An already inheritable writer keeps its
existing borrowed route. These changes introduce no native mutex across RPC or
fork waits and supply no privileged-entry or saved-ID policy.

## Focused local controls

The existing registrations retain their names and deadlines. Run the first two
from the server checkout and the last two from the Darling root checkout:

```sh
sh tests/run-exec-attempts.sh
sh tests/run-exec-protocol-transport.sh
python3 tests/mldr/run-xnu-exec-transition.py
python3 tests/mldr/run-exec-transition.py
```

The working batch's ordinary local results are:

| Actual-source control | Passing assertions |
|---|---:|
| Process and RPC handlers, native listener and image ownership | 133 |
| Generated C client transport and private carrier parser | 96 |
| Generated Checkout constructor and actual Message ownership | 57 |
| XNU caller, real descriptor cleanup and controlled native boundaries | 142 |
| Loader startup, carrier negotiation and completion order | 61 |
| Loader source-object and mapping ownership | 28 |

The Process controls cover both monitor-before-RPC and RPC-before-monitor
orderings, concurrent pending entries, duplicate acknowledgements, wrong
incarnation and unissued IDs, active replacement refusal during unlocked task
preparation, worker callers, dead/missing callers and release before reply.
They execute complete production method bodies with controlled task/thread and
monitor seams; the task adapters do not reproduce guest saved-ID rules.

The wire control executes the newly generated wrapper over real native datagram
socket pairs. It checks full-width request identities without descriptors,
success and server refusals, truncated and oversized replies, unexpected
ancillary descriptor cleanup, lost reply errors and transport atomic-scope
restoration. The existing constructor and image-transfer controls remain.

The caller control executes the complete current `sys_execve` and helper bodies.
It keeps original error results across cancellation failures, checks exact
call ordering, retains listener fallback, and exercises existing masks and
borrowed lifetime writers. Its signal and RPC boundaries are controlled;
classification files, listener pipes, duplicate writer identities and descriptor
flags are native objects. The preceding caller at XNU
`539e2b986b55c1e9a6f389de0f0c9252424745a7` executes these same 142 assertions
with 24 failures when compiled with the current shared header. That comparison
measures caller-body differences, not a historical matched-runtime run.

No new full CI or guest result is supplied by these controls. The independent
exec witness must still observe actual checkout, native failure, the bound
cancellation request/reply, early registration and completion on one runtime.
Public event-fence validation, unequal-credential discrimination and actual
fork-boundary capture remain separate requirements. No libkqueue code is
changed by this increment.

## Provenance

This implementation follows the existing Darling Process/RPC/native-exec paths
and the accepted matched-runtime lifecycle. Native rollback uses public Linux
[`sigprocmask`](https://man7.org/linux/man-pages/man2/sigprocmask.2.html),
[`fcntl` descriptor flags](https://man7.org/linux/man-pages/man2/F_GETFD.2const.html)
and [`execve`](https://man7.org/linux/man-pages/man2/execve.2.html) contracts.
The implementation and fixtures are independently written project code.
No restricted implementation, binary instruction inspection, application
special case or undocumented guest credential rule was used.
