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

// A shared_ptr alias may share just the address or just the owner.
// Every attachment, fork and route must agree on both.
inline bool sameIdentity(const Identity& left, const Identity& right) noexcept {
	return left && left == right && !left.owner_before(right) && !right.owner_before(left);
}

// Select the transport before a Process is attached. This never grants
// managed execution. select() still authenticates the attached identity.
inline int transport(Source source, Peer& result) noexcept {
	switch (source) {
		case Source::Legacy: result = Peer::Native; return 0;
		case Source::Composefs: result = Peer::Managed; return 0;
		default: return -ENXIO;
	}
}

inline int checkout(Source source, bool macho, int image, Peer& result) noexcept {
	if (image < -1 || (!macho && image >= 0)) return -EINVAL;
	Peer candidate;
	if (int error = transport(source, candidate)) return error;
	if (candidate == Peer::Managed && (!macho || image < 0)) return -EOPNOTSUPP;
	result = candidate;
	return 0;
}

// Both initial checkout and replacement startup require the same live session.
struct Session {
	bool attached, x86_64, forkCheckedIn, capture, signingEnforced;
	int status() const noexcept {
		return attached && x86_64 && forkCheckedIn && capture && signingEnforced ? 0 : -EOPNOTSUPP;
	}
};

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
			if (!sameIdentity(startup, *attachment)) return -EOPNOTSUPP;
			result = Peer::Managed;
			return 0;
		default: return -ENXIO;
	}
}
}
}
