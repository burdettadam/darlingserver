#ifndef _DARLINGSERVER_STARTUP_COMPOSEFS_GENERATION_HPP_
#define _DARLINGSERVER_STARTUP_COMPOSEFS_GENERATION_HPP_

#include <darlingserver/image-generation.hpp>
#include <darlingserver/readonly-guest-stat-policy.hpp>

namespace DarlingServer {
class Server;
class StartupComposefsCoordinator;
namespace Filesystem { class FilesystemAuthority; }

// One fixed, independently selected Composefs generation whose complete
// native capture/drop transaction finished in this process and namespace.
// There is no promotion from a borrowed-FD investigation capture. The trusted
// startup caller must first reap its fixed upstream mount helper and establish
// the source-FD relationship, private exposure and image protection. The
// separate StartupComposefsCoordinator enforces that fixed protected helper
// contract. This owner itself does not attest helper provenance or turn
// caller-supplied paths into proof of their mounted source relationship.
//
// Keep the selected view attached in the existing instance mount namespace.
// Destroying this capability closes its root reference; it never unmounts.
// The mount and its upstream repository/image lock can outlive this owner,
// the server and launchd through another process or namespace reference. The
// fixed instance must retire all of those before expecting upstream GC.
// This owner provides no production selector or guest admission.
class StartupComposefsGeneration {
	Filesystem::ComposefsGenerationSelection _selection;
	Filesystem::ComposefsGeneration _generation;
	// Only the protected installed-selection coordinator supplies this.
	std::optional<Filesystem::ReadonlyGuestReportingSelection> _reporting;

	static StartupComposefsGeneration checkedForServer(StartupComposefsGeneration&& prepared);
	friend class Server;
	friend class StartupComposefsCoordinator;
public:
	StartupComposefsGeneration() = default;
	StartupComposefsGeneration(const StartupComposefsGeneration&) = delete;
	StartupComposefsGeneration& operator=(const StartupComposefsGeneration&) = delete;
	StartupComposefsGeneration(StartupComposefsGeneration&&) noexcept = default;
	StartupComposefsGeneration& operator=(StartupComposefsGeneration&&) noexcept = default;

	// Parent-only, after the guest clone and fixed helper retirement, before
	// workers or protected inputs exist. Preflight errors preserve native state
	// and output; failures following native mutation terminate, without legacy
	// fallback. The complete independently supplied selection is retained.
	static int captureAndDrop(const char* absoluteGenerationPath,
		const char* absoluteImagePath, const char* absoluteMountedRootPath,
		const Filesystem::ComposefsGenerationSelection& selection, StartupComposefsGeneration& output);

	explicit operator bool() const noexcept { return bool(_generation); }
	// An empty handoff is inert. A populated lookup observes the exact selected
	// policy/image identity and the capture process's current confinement; it
	// never repairs a dumpable process or changes native credentials.
	int get(const Filesystem::ComposefsGeneration*& output) const;

	// Dormant component continuation after the checked startup handoff. Reuse
	// the existing consuming authority join, including its operation-time
	// confinement checks. Success empties this owner without detaching the
	// instance mount; a refusal preserves both owners. No raw FD escapes.
	int consumeForInvestigation(Filesystem::FilesystemAuthority& output) &&;
};
}
#endif
