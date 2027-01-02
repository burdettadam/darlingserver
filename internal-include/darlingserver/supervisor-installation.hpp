// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/startup-composefs-selection.hpp>
#include <darlingserver/utility.hpp>
#include <memory>
#include <darlingserver/supervisor-standard-protocol.hpp>
#include <darlingserver/startup-birth.hpp>

namespace DarlingServer {
// Fixed launch resources. The selected IDs are expectations,
// never a requester identity or an authorization decision. Keep these pins
// alive through the event loop. The server still verifies its own mount.
struct SupervisorSelection final {
	StartupComposefsSelection selection;
	FD image, caller, server, loader;
	// Absent only for enrollment without an initial capture.
	std::optional<FD> initialImage;
	std::optional<StartupWriterIds> writer = std::nullopt;
	// Only installed observed startup requires an image at final release.
	bool deliverInitialImage = false;
	// Standard stream policy only. Never a grant to change credentials.
	std::optional<SupervisorStandardProtocol::Command> privateCommand{};
	const char* commandLine = nullptr; // Static installation configuration only.
	bool requiresSelectedCommand = false;
};

// The installed service obtains its immutable selection only through this
// verifier. Publish all pins together after checking the complete record.
int loadSupervisorInstallation(std::unique_ptr<const SupervisorSelection>& output);
}
