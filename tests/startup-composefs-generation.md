# Dormant fixed-instance Composefs startup owner

`StartupComposefsGeneration` represents one independently selected policy and
image after the complete native `ComposefsGeneration::captureAndDrop` transaction.
It cannot be prepared from a borrowed-FD investigation capsule. Selection is
copied before native mutation, a populated output refuses replacement, and every
lookup checks the exact policy/image identity and captured process confinement.
Failure after the transaction returns successfully but before the typed handoff
completes retires the candidate and terminates with `EX_OSERR`.

The Server member is checked before startup directory declarations, WorkQueue
construction and client socket creation. The real parent startup slot remains
empty. A populated future slot must skip the legacy privilege drop and
dumpability change because its native transition is already complete. There is
no production selector, helper launcher, activation or guest attachment.
The consuming investigation continuation uses the existing shared authority
constructor; it adds no permission engine, store or collector.

## Mount and helper boundary

Before invoking the owner factory, the trusted caller must reap the fixed
upstream mount helper and verify source-FD mounting, image protection and private
exposure. The pinned upstream helper can fall back to a proc pathname, so helper
success alone does not establish this boundary. The native fixture observes its
trace independently before allowing capture. Tracing, helper paths and protocol
commands occur only in the test consumer, never in the owner API.

One selection remains attached in the existing instance mount namespace; neither
the factory nor the owner performs another namespace transition. The owner
destructor only retires its local capability. The attached mount can outlive it
through the server, launchd, other namespace members or external namespace
references. There is no ordinary-privilege destructor `umount` and no permanent
privileged supervisor. Upstream GC release is a separately observed consequence
of retiring all process, namespace and root references, not a synchronous
destructor promise.

## Ordinary ownership test

Run `sh tests/run-startup-composefs-generation.sh c++` as an ordinary native
user. This compiles the actual owner and pre-worker transfer with explicit model
capture and authority types. Real ordinary IDs, dumpability, fork and descriptor
retirement exercise selection mismatch, confinement refusal, output preservation,
consumption, final release and terminal post-transaction handoff failure. It does
not qualify native privilege transition, Composefs or mount lifetime.

`tests/build-composefs-authority.sh /absolute/output` builds the actual native
consumer, including the new owner translation unit. `--ordinary-refusal` also
checks that an ordinary caller cannot construct this owner and that an empty
pre-worker handoff remains inert.

## Actual native fixture protocol

The existing consumer has a separate fixed mode:

```
consumer --startup-owner GENERATION_DIRECTORY GENERATION_ID MANIFEST_SHA256 \
    IMAGE_PATH IMAGE_VERITY_SHA256 MOUNTED_ROOT FINAL_UID FINAL_GID \
    HELPER REPOSITORY TRACE [--helper-failure|--wrong-image-digest]
```

The outer fixture establishes one instance mount namespace. The consumer clones
a launchd-like ordinary PID-namespace init sharing that namespace, before opening
any protected source. This child keeps the same ordinary dumpability as live
launchd, arms `PDEATHSIG` after its credential changes, and waits on its only
non-stdio descriptor. The parent then follows these bounded phases:

| Event | Independent supervisor action | Release |
| --- | --- | --- |
| `phase: instance` | Observe parent/child namespace, IDs and exact descriptor inventories. | `M` |
| `phase: mounted` | Verify helper receipt, helper retirement and traced source-FD mount without fallback. | `C` |
| `ready: true` | Observe ordinary parent confinement and the sole root capability; remove the named ref and run upstream live GC. | `G` |

The helper uses the fixed packaged native loader and `mount` command under
`strace --kill-on-exit`; only the helper is traced. Parent capture/drop is not
traced. The typed owner passes the same private check used by the real Server
initializer, then is consumed into the existing authority. This native component
does not instantiate the full Server or start its workers.

After `G`, the child is denied all protected source paths and the parent's root
descriptor. The parent reaps it, runs shared guest-policy/path/open-description
checks and verifies the authored bytes from the unique A-only payload after live
GC, then retires its capability. The outer fixture separately observes normal
exit, parent `SIGKILL`, wrong-image capture failure, helper refusal and an external
namespace descriptor held beyond both processes. It must verify image and unique
payload retention while any attached namespace remains, then eventual collection
after the final reference is released.

The deliberate absent-image helper control reports `phase: helper-refused`,
helper return code 2 and a reaped child, then exits 72 before capture. The wrong
selected-image control reaches the actual transaction after `C` and must terminate
with 71 before readiness. Generic startup or helper failures do not satisfy
either control. Every result keeps `runtime_admitted` and `production_startup`
false; production source-FD enforcement and authenticated guest routing remain
separate work.
