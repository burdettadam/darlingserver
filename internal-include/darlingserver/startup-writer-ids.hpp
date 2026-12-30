// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <algorithm>
#include <sys/types.h>
#include <vector>

namespace DarlingServer {
// Native identities only. Guest search IDs and request data never select a writer.
struct StartupWriterIds {
	uid_t uid;
	gid_t gid;

	bool separateFrom(uid_t user, gid_t primary) const noexcept {
		return uid && gid && user && primary && uid != user && gid != primary &&
			uid != static_cast<uid_t>(-1) && user != static_cast<uid_t>(-1) &&
			gid != static_cast<gid_t>(-1) && primary != static_cast<gid_t>(-1);
	}
	bool inGroups(const std::vector<gid_t>& groups) const noexcept {
		return std::find(groups.begin(), groups.end(), gid) != groups.end();
	}
};
}
