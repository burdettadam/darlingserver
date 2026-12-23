# Protected legacy lower projection

The private publisher keeps its tree at native 0700/0600, independently
of authored guest modes. Requiring that tree itself as the ordinary-user
readable and executable legacy lower cannot produce a healthy guest.
The indexed protected startup path can now also accept a different lower,
but only via a root-captured, read-only, unmapped ext-family bind mount with
nosuid/nodev and a complete correspondence to the protected generation.

The separate projection is deliberately limited to publicly readable
payloads and publicly traversable directories. Private guest inputs,
partial execute permissions, native set-ID, group/other write, unlisted
objects, changed bytes or link targets, split or merged hard-link groups,
unknown mount state and cross-mount lookups are refused. The publisher's
private input stays private. Its authored owners remain the source of
guest ownership reporting; neither native IDs nor projected mode authorize
a credential transition.

Before the native drop, trusted startup captures the actual lower used by
kernel OverlayFS, checks the mount and pins its root. After protected
generation capture and permanent drop, both this lower and the detached
read-only origin reference must match the independently authored complete
graph, payload digests, and link partition. Root correspondence and the
origin index are published together only after all checks pass. The original
exact-object path remains available when it is valid. A failure cannot
activate an unprotected fallback. The public-lower path is not used outside
the indexed protected startup branch.

Ordinary host controls run against actual files and do not mint a trusted
mount proof. The separate mounted control runs only on a disposable public
GitHub-hosted runner, using a bounded inert fixture, a native-root private
mount namespace and a real permanent drop to ordinary IDs. Neither control
starts Darling or qualifies a full protected installation. The supported
kernel's mount observation must succeed; no fake mount proof is accepted.

    sh tests/run-legacy-projection.sh c++
    sh tests/run-legacy-projection.sh c++ mounted  # qualified hosted lane only

Persistent writable-account metadata, the full image publication and
configuration, mounted guest stat, restricted execution and PAM remain
separate production requirements.
