// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cerrno>
#include <memory>

namespace DarlingServer {
class StartupFilesystemIdentity;

namespace ExecRouting {
enum class Source { Empty, Legacy, Composefs };
enum class Peer { Native, Managed, DevelopmentStat };
using Identity = std::shared_ptr<const StartupFilesystemIdentity>;

// The caller validates confinement and locks the Process and Thread first.
// A null attachment is distinct from a session with no startup identity.
inline int select(Source source, const Identity& startup, const Identity* attachment,
	bool writableReporting, bool previouslyAttached, Peer& result) noexcept {
	switch (source) {
		case Source::Legacy:
			if (attachment && !*attachment && writableReporting) {
				result = Peer::DevelopmentStat;
				return 0;
			}
			if (attachment || previouslyAttached) return -EOPNOTSUPP;
			result = Peer::Native;
			return 0;
		case Source::Composefs:
			if (!startup || !attachment) return -ENXIO;
			if (startup != *attachment || startup.owner_before(*attachment) ||
				attachment->owner_before(startup)) return -EOPNOTSUPP;
			result = Peer::Managed;
			return 0;
		default: return -ENXIO;
	}
}
}
}
