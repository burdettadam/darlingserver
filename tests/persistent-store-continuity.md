# Writable record-store continuity

The ordinary development Store owns one locked private directory and the
currently admitted record descriptor. It remains an ordinary native-user
store: the owning account can tamper with it and it is not an authenticated
production publisher or source of credential authority.

The record store now retains the directory's native device/inode and owner/group
at open. Read and publish must revalidate that identity and mode 0700. Unexpected
membership is refused before staging; the one pending name is allowed only
during a publication. Reads cannot silently adopt a different active inode
within an open session, even if its encoded bytes are identical. Publication
checks directory protection and both active/pending names again before rename,
then checks the final name and retained descriptor after directory sync.
Pre-rename refusal leaves the previous record unchanged and any residue explicit.
A post-rename failure remains distinguishable by publicationRenamed(), so the
authority does not treat an indeterminate publication as a clean rollback.

Independent native tests change directory permissions, introduce unexpected
names, replace a record inode with identical bytes, and inject directory drift
at both rename boundaries. The original codec, graph, fault and ownership
round-trip controls remain unchanged. These are bounded change checks, not a
promise against an adversarial same-native-UID writer or a full atomic
transaction over guest data and records. Native-root isolated storage ownership,
the protected writer channel, and production startup/guest-stat wiring remain
separate required boundaries.

The active record observation also retains the exact validated canonical checksum
and native stamp across calls. Read rejects a rewritten retained inode instead
of adopting the new valid checksum. Publication rechecks the active bytes,
checks the synced candidate bytes against the independently encoded checksum at
the rename boundary, and observes the final bytes after directory sync. The
streaming comparison uses only bounded buffers and does not disturb native
descriptor offsets. A post-rename error leaves no admitted observation in the
open session; recovery requires an explicit close/reopen. The ordinary record
format is unchanged.

Independent tests use a valid alternate canonical encoding of the same width
and the same inode, including a fault-boundary rewrite of the pending file and
a rewrite after rename. The former preserves the old active record and reports
residue; the latter reports indeterminate publication and refuses further reads
of that open session. A reopen still depends on an independently trusted
storage owner: these bounded observations are not an authentication mechanism,
a protected root writer channel, or a defense against all same-UID races.

## Separate native writer storage candidate

ProtectedWriterStore wraps the existing record codec and store, without
giving the guest supervisor a writer descriptor. Native startup must provision
a distinct, exclusive nonroot UID and GID and a private 0700 directory below
a root-controlled physical parent. The writer must run without capabilities
or supplementary groups, with no-new-privileges and nondumpable state, in
the explicitly pinned native user and mount namespaces. Conditions and
directory identities are revalidated before and after storage operations;
a failed post-rename observation requires an explicit reopen.

The disposable native qualification runs the same binary as the ordinary
guest account and a separately confined writer, checks writable parent and
namespace-pin refusals, and publishes/reloads records across independent
writer processes. No host accounts are created. This boundary is not a
production provisioning service, a guest request authentication channel, or
an activation of guest ownership or privileged execution.

## Authenticated native writer channel and authority join

The native startup coordinator must create the private credential-enabled
socketpair before exposing guest RPCs and retain both exact child pidfds.
The channel authenticates every packet with kernel SCM_CREDENTIALS
(PID, UID, GID) against the startup-bound peer, verifies the retained pidfd
and its live PID, and requires nondumpable, permanently ordinary credentials
with no-new-privileges. Only immutable, fully sealed record memfds cross this
channel. Requests are serial, bounded, and checked for an exact next snapshot
sequence and unchanged volume/root/generation profile. An uncertain
post-send publication is indeterminate; never retry it on another channel.

The typed mutable authority join uses the same existing pinned inventory,
permission, mutation, and orderly-close code as the ordinary development
store, but routes publications through the isolated writer without retaining
a local store FD. It requires explicit complete writable object pins and
reporting selection. The native fixture exercises wrong PID, same-UID
inherited endpoint, replay, different volume, and hard-link owner persistence
across separately created processes. These are component joins, not an
activation of the general guest overlay access path: trusted production
provisioning, protection of the data namespace and guest request binding
remain distinct. No ordinary startup or restricted execution gate is relaxed.

## Native startup writer and private writable roots

StartupRecordWriter supplies a single-threaded native root bootstrap after
the waiting guest has been cloned. It retains the exact authority and writer
pidfds, isolates the writer child to three startup descriptors before dropping
all native IDs, and waits for the actual channel's peer/store-ready receipt.
Only the same permanently ordinary, nondumpable, no-new-privileges parent
can consume the private channel; early adoption refuses and retires it.
The configured writer identity and physical store remain administrator
provisioned (not selected by guest RPC or the user-controlled prefix).

StartupWritableRoots retains exact data/stage sibling directory pins from a
root-only physical parent before that drop. It verifies the protected ext
filesystem and unmapped mount, refuses writable/unprotected parents, and
after the drop requires actual denial of native search on the parent. The
typed authority join uses this exact root-captured sibling proof instead of
walking '..' through an intentionally inaccessible directory. The ordinary
ancestry checks remain unchanged; the proof is checked before operations
and around publication and close. The existing independent complete
inventory and record graph validations still control every seed/resume.
This captures a private backing substrate, not a public mount or a proof
against arbitrary administrator-created alternative mount aliases.

The native hosted test drives the complete coordinator, real native IDs,
root-private data/stage, actual shared hard links, a protected writer-backed
mutation and successful close/restart; it also checks that native pathname
traversal is denied and the backing owner is unchanged. Local compilation
does not qualify the native root test. Neither the selected runtime mount
registry nor general guest overlay path dispatch uses this substrate yet.
