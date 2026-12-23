// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/filesystem-object.hpp>

namespace DarlingServer::Filesystem {

// Private data/stage siblings captured by native root after guest clone.
// An administrator must provision the physical parent and its two children;
// no path, metadata or device assignment comes from the guest. The ordinary
// server can use held children after its drop, but a same-UID guest cannot
// traverse their root-only parent by name. This does not route a live overlay.
class StartupWritableRoots {
	Object _parent, _data, _stage;
	pid_t _server = -1;
	uid_t _uid = 0;
	gid_t _gid = 0;
	int status(int data, int stage) const;
	friend class FilesystemAuthority;
public:
	StartupWritableRoots() = default;
	StartupWritableRoots(const StartupWritableRoots&) = delete;
	StartupWritableRoots& operator=(const StartupWritableRoots&) = delete;
	static int capture(const char* absoluteParent, uid_t uid, gid_t gid,
		std::shared_ptr<const StartupWritableRoots>& output);
	// Exact names supplied by the trusted inventory producer. The authority
	// independently enumerates its tree and refuses omissions, extra names,
	// changed identities and external hard links.
	int pin(const std::vector<std::string>& paths, WritableObjectPins& output) const;
};
}
