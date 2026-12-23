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
