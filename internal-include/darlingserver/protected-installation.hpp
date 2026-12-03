#ifndef _DARLINGSERVER_PROTECTED_INSTALLATION_HPP_
#define _DARLINGSERVER_PROTECTED_INSTALLATION_HPP_

#include <darlingserver/filesystem-object.hpp>
#include <string_view>

namespace DarlingServer::Filesystem {

// Native installation-input protection, not a source of guest UID/GID/mode.
// These internal helpers inspect the actual held objects, including every
// lexical parent. They do not authenticate arbitrary namespaces or confer a
// guest permission. Call environment() immediately before the other helpers
// during the single-threaded startup snapshot; do not retain its result across
// namespace/credential changes.
class ProtectedInstallation {
private:
	static int objectImpl(int borrowedFd, bool finalNode);

public:
	// The complete native ID range must map identically. Root launcher mode by
	// itself also permits containers and therefore cannot establish this fact.
	static bool identityMap(std::string_view bytes) noexcept;
	static int environment();
	// Query the unique mount ID belonging to this same held descriptor. Missing
	// kernel fields, detached/invisible mounts and any mount ID mapping refuse
	// protection; process identity maps do not establish this separate fact.
	static int unmappedMount(int borrowedFd);

	// Only ext2/3/4 inputs and ancestors are supported initially. The filesystem
	// type restriction is necessary, not generic mount-owner attestation.
	// Root ownership and no group/other write bits are backing constraints only.
	// Effective write access is checked on the same descriptor (including ACLs).
	// A symlink's mode is immaterial; its protected parents control replacement.
	static int object(int borrowedFd);
	// A final declared directory's root-owned node can be retained even when
	// its contents are writable (for example private/tmp). Its parent must be
	// protected. This proves nothing about entries, xattrs or timestamps, and
	// must never be used for a traversal parent, lower root or catalog directory.
	static int declaredNode(int borrowedFd);
	static int directoryHierarchy(int borrowedDirectory);

	// Open a configured absolute native directory component by component from
	// /, checking held ancestors before opening descendants. No pathname check
	// followed by a separate reopen, no links and no weaker syscall fallback.
	static int openDirectory(const char* absolutePath, Object& output);

	// The starting directory has already passed directoryHierarchy(). Every
	// physical intermediate parent, declared or not, is checked. No cross-mount
	// lookup is permitted below this installed lower. The final link is held.
	static int openObject(int borrowedDirectory, std::string_view relativePath,
		Object& output);
};

}
#endif
