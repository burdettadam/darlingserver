// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/startup-composefs-selection.hpp>
#include <darlingserver/utility.hpp>
#include <memory>

namespace DarlingServer {
// Fixed local installation evidence only. The selected IDs are expectations,
// never a requester identity or an authorization decision. Keep these pins
// alive through the event loop. The server still verifies its own mount.
class SupervisorInstallation final {
	SupervisorInstallation() = default;
public:
	StartupComposefsSelection selection;
	FD image, initialImage, caller, server, loader;

	// Publish all references together only after checking the credential,
	// generation, selected bytes and executable identities.
	static int load(std::unique_ptr<const SupervisorInstallation>& output);
};
}
