# Path policy header composition correction

Published component `c5f028e79402a8155c0c9f30e13d1a9788228465` introduced a
`DarlingServer::Filesystem::FinalSymlink` enum in the recorded pathname header.
The existing native-object header already declared that name for its two-choice
native mount lookup policy. A translation unit including both headers fails
with a multiple-enum-definition diagnostic. The earlier runtime drivers
compiled these interfaces separately, so their passing receipts did not cover
this header composition.

The correction renames only the new enum and its new-unit callers to
`PathFinalSymlink`. The native `FinalSymlink::{Follow,NoFollow}` API stays intact.
Path traversal behavior and the three `Follow`, `Retain`, `Reject` choices are
unchanged. No authority body, handle capture, store format, production route,
native mount policy or held unit changes in this correction.

The existing context test now includes `filesystem-object.hpp` followed by
`filesystem-path-resolver.hpp`. Static assertions require distinct types and
the existing members of both enums. Both the standalone path runner and its
registered CMake target compile this same test, so the two entry points cover
the header join without a new test name or duplicate runtime driver.

The exact published headers and dependencies, the two-include translation unit,
compiler command and failing diagnostic are retained in the correction
evidence. This is a **compile-time regression**, not a runtime behavior failure
or a missing-API baseline comparison. The separate legacy retained-path
comparison remains in the original component evidence and is not relabeled.

The identical two-include translation unit passes strict syntax against the
corrected headers. The standalone runner passes 50 context and 107 resolver
controls; the actual CMake build and both registered CTests also pass, retaining
the same 157 runtime controls. The static assertions are compile-time coverage
and do not inflate that runtime count.

`filesystem-path-enum-results.json` records these outcomes with source, command
and log hashes. The 204 authority controls
are not rerun for an enum-only change; their prior passing result remains
historical. No full build, full CI, guest or package qualification is claimed.
