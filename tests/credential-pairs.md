# Approved paired credential development contract

On 2026-12-03 the user explicitly approved saved-ID development and delegated
the architecture choice. The selected fork contract is implemented in the
general task credential layer, with the saved-ID gap isolated as a `QUIRK:`.
This is development approval, not a claim of guest, sudo, macOS 26.4, or ARM
qualification. The earlier unreviewed observations remain historical evidence.

## Contract and boundary

The existing RPC operations `dserver_credential_setreuid = 5` and
`dserver_credential_setregid = 6` now accept the real ID in `first` and effective
ID in `second`. `UINT32_MAX` leaves that individual ID unchanged; all other
32-bit values are identity values, including `UINT32_MAX - 1`. Wire numbers,
request/reply layouts and the single-ID setter contracts are unchanged.

Authorization uses the complete pre-call tuple. A caller with effective UID
zero can request any supported values for either pair. For all other callers:

| Requested field | Accepted values |
| --- | --- |
| Real UID or GID | Unchanged sentinel, previous real ID, previous effective ID |
| Effective UID or GID | Unchanged sentinel, previous real, effective, or saved ID |

Both operands must pass before either changes. A saved-only **real** request
is conservatively denied; the native matrix did not measure that case, and
the archived Apple manuals describe real/effective swaps without granting that
additional real-ID transition. This restriction is deliberately distinct from
saved-only effective restoration, which the native matrix did measure.
Effective GID zero or saved UID zero alone never grants privileged authority.

Every successful pair sets its saved ID to its **resulting effective ID**,
including `(-1,-1)` and an effective-to-real request. This is the minimal
general inference adopted from the measured observations. It is not a direct
saved-ID reading or a universal Darwin formula established by those tests.
There is no application, version, or executable-name dispatch.

The six IDs, related Mach token fields and sticky credential taint commit under
the existing task lock. A saved-only change taints the task without publishing
unchanged tokens. Changed tokens publish once after unlocking. A denied pair
leaves all IDs, tokens, taint and notifications unchanged. The UID failure
atomicity guarantee is a conservative development choice consistent with the
recorded observations; it does not add permission to perform a transition.
Supplementary groups are independent and unchanged.

`Process::credentials` continues to select the current retained task, retry
after contention, exclude setters during an active exec attempt, and notify
or release references outside the Process lock. No new lifetime or locking
path was introduced for pairs. Fork initialization inherits the committed
snapshot through the existing credential initializer.

## Public evidence and limits

The archived Apple [setreuid manual][setreuid] and [setregid manual][setregid]
describe simultaneous real/effective assignment, unchanged operands and
unprivileged swaps. They omit the saved-ID update formula. Apple's
[Secure Coding Guide][guide] separately warns that paired setters can change
saved IDs and recommends effective-only setters for temporary changes. These
documents establish the public operation boundary without supplying an
implementation.

The project's independently written [native fixture][fixture] exercised those
public APIs. [Intel job 142890569124][native] in run `46716686067` recorded:

- macOS 26.6.1, build 25G76; Darwin 25.6.0; x86_64.
- A root-owned, mode-6755 fixture invoked by an ordinary runner, starting with
  `(ruid,euid,rgid,egid) = (501,0,20,0)`.
- 30 independent paired calls and 120 independent restoration challenges.
- Each GID challenge dropped effective UID before probing restoration.
- The ARM job was cancelled before execution; the aggregate workflow was not
  a successful cross-architecture run.

The exact fixture SHA-256 is
`733213c407ce00977133c594af726e4263ca5c024a037963f348772d5fe8b65a`;
the retained decoded native log SHA-256 is
`4f823d59e6daff965b3ac6b70c438c14c8cfb74be822c8ab49cb08139f828bcb`.
The fixture source is bound to root revision
`9efd83b54e060646aa3397c78b994aba024e4d40`; no retained signed executable digest
was recovered. Full case data and the provenance restrictions remain in the
root `tools/darwin-credential-contracts/OBSERVATIONS.md` and
`tools/upstream-sudo/credential-pairs/SAVED-ID-REVIEW.md` records.

Two measured distinctions drive the saved-ID choice. Let `R` be the nonzero
invoking real ID and `A = 61001`. The same distinctions were measured for UID
and GID:

| Before `(real,effective,saved)` | Pair | Resulting real/effective | Independent restoration after normalizing effective to real |
| --- | --- | --- | --- |
| `(R,0,0)` | `(-1,R)` | `(R,R)` | Zero is rejected |
| `(R,A,0)` | `(-1,-1)` | `(R,A)` | `A` is accepted; zero is rejected |

These cases contradict preserving the previous saved zero for the respective
calls. All 30 measured cases are consistent with assigning saved to the
resulting effective ID. Generalizing that assignment to other supported states
is the explicitly approved inference. A challenge that accepts only the real
ID cannot distinguish a saved ID equal to real from an untested saved value;
the implementation's complete six-ID formula is therefore broader than the
raw observations. Nonzero saved IDs, repeated explicit-current calls, and
saved-only real denial have host coverage under the chosen development rule,
not new native measurement.

## Tests and explicit old-contract migration

`tests/run-host.sh credential_pairs` and CTest `darlingserver_credential_pairs`
compile the actual `duct-tape/src/task-credentials.c`, with the existing
pthread task-lock stand-in and public project credential types. The fixture
contains no copy of the pair implementation. Its native outcome table is
independent of the implementation and records expected restoration acceptance
directly. Each of its 120 challenges inherits a separate post-call task, so
one successful restoration cannot authorize a later challenge.

The 650 checks cover the 30 measured calls and restoration matrix, pre-call
authorization, both partial-rejection directions, saved-only real refusal,
nonzero saved effective restoration, high unsigned IDs, repeated unchanged
pairs, complete tokens, taint, notification locking, fork inheritance, and
10,000 unprivileged swaps against 10,000 fork snapshots in each domain.

Before editing, the old source at
`1eb530e41636204ab30dba69f90b4844464667a6` passed its existing intentional
unsupported contract: 135 credential-operation checks, 14 Process checks, and
23 credential-taint-query checks. That old source and those original fixtures
are retained by exact source hashes in the accompanying
[old-contract receipt](credential-pairs-baseline.json). Only the two task-table
rows and two Process assertions that deliberately expected pair
`EOPNOTSUPP` are migrated. Their replacement expectations are approved pair
success or permission denial, as appropriate to each existing fixture.
The unrelated-target, invalid-input, legacy RPC write refusals and negative
state-preservation coverage remain in place.

The identical new pair fixture compiles and runs against that old source:
**650 checks, 228 failures**. These are behavioral failures of an existing RPC
operation, not missing-API compilation failures. The new implementation gives
**650 checks, zero failures**. A separate synthetic mutation control changes
only saved-ID assignment to conditional preservation when real is omitted and
effective is omitted or equals old real. It gives **650 checks, 40 failures**.
That mutation is neither historical code nor a native observation, and is not
part of the shipped implementation. It demonstrates that equal real/effective
outcomes cannot make the restoration controls pass with the wrong saved rule.

The Process fixture additionally covers pair retry after task replacement,
exit/removal during a wait, refusal during active exec, permanent privilege
drop, supplementary-group preservation, reference cleanup, and notifications
outside both locks. It uses production `Process::credentials` extracted
unchanged and linked to the actual C task implementation.

The local runs use AddressSanitizer and UndefinedBehaviorSanitizer. LeakSanitizer
cannot operate under this execution environment's tracing, so the failed
infrastructure attempt is retained and the completed runs use
`ASAN_OPTIONS=detect_leaks=0`. They execute no guest server and alter no host
identity or permissions.

The final focused host cohort passes all nine drivers: pairs (650), existing
credential operations (135), Process credentials (27), taint query (23),
legacy write refusal (31), task credentials (29), credential taint (28),
token readers (10), and fork snapshot (12): **945 checks, zero failures**.
The actual CMake registration also builds and passes the four focused CTests
for pairs, operations, Process credentials and taint query. Strict GCC C syntax
checks pass with `-Wall -Wextra -Werror -Wno-attributes`; that sole exception
is the existing public-header `flag_enum` attribute unsupported by GCC, whose
unmodified failure output is retained. This does not test a full server build.

## Matching clients and independent runtime qualification

Clients must route each pair through one `credentials` RPC with operations
5/6 and the unchanged uint32 operands. Composing two single-ID setters,
relying on a process-local saved-ID cache, or treating `-1` as an invalid pair
operand would violate this contract. RPC errors remain negative host errno
for translation at the syscall boundary. A successful six-ID reply is one
coherent post-call snapshot. Backend support alone does not update libc,
qualify a matched build, or prove runtime behavior.

An independent runtime discriminator must use a verified set-ID fixture to
start with nonzero real IDs and saved zero, rather than equal IDs. Isolated
children should reproduce both rows in the table above, then normalize the
effective ID and challenge the previous saved zero and resulting effective
ID independently. A separate temporary-drop control using `seteuid` or
`setegid` must still restore the saved zero. Group challenges must first drop
effective UID. The observed result must include runtime/build identity, exact
source and executable bindings, inputs, return codes, errors, and cleanup.
Host fixture results must not synthesize the independent guest saved-ID gate.

## Provenance

Implementation and tests were independently written from public Apple API
documentation, the recorded independently authored public-API fixture, and
the existing Darling credential lock/RPC/token interfaces. No external
implementation, restricted Apple material, disassembly, corecrypto material,
application-specific logic or new dependency informed this change.

[setreuid]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setreuid.2.html
[setregid]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setregid.2.html
[guide]: https://developer.apple.com/library/archive/documentation/Security/Conceptual/SecureCodingGuide/Articles/AccessControl.html
[fixture]: https://github.com/burdettadam/darling/blob/9efd83b54e060646aa3397c78b994aba024e4d40/tools/darwin-credential-contracts/credential-pairs.c
[native]: https://github.com/burdettadam/darling/actions/runs/46716686067/job/142890569124
