// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef _DARLINGSERVER_INDEXED_OVERLAY_PREPARATION_HPP_
#define _DARLINGSERVER_INDEXED_OVERLAY_PREPARATION_HPP_

#include <darlingserver/prefix-setup.hpp>
#include <darlingserver/startup-directories.hpp>
#include <darlingserver/utility.hpp>
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>

namespace DarlingServer::PrefixSetup {

enum class IndexedPreparation { Complete, Incomplete, InvalidSource };

// Ordinary preparation of an unmounted prefix, shared with the native
// indexed-overlay qualification. This does not attest guest ownership or
// authorize any operation. Keep the measured source alive through assembly.
inline IndexedPreparation prepareIndexedOverlay(
	const Filesystem::OverlaySource& measured, const std::string& configuredPath, int upperFd) {
	if (!measured.readOnly) return IndexedPreparation::InvalidSource;
	constexpr int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
	FD lower(open(configuredPath.c_str(), flags));
	if (lower.fd() < 0 || measured.check(lower.fd())) return IndexedPreparation::InvalidSource;

	// Do not migrate a legacy eagerly mirrored tree in place.
	struct stat stamp;
	if (fstatat(upperFd, mirrorStampFileName, &stamp, AT_SYMLINK_NOFOLLOW) == 0 ||
		errno != ENOENT) return IndexedPreparation::InvalidSource;

	// The same resume walker handles both a fresh prefix and interrupted
	// preparation, without issuing an eager mirror stamp.
	bool complete = resumeOverlayDirectories(lower.fd(), upperFd);
	FD reopened(open(configuredPath.c_str(), flags));
	if (reopened.fd() < 0 || measured.check(lower.fd()) || measured.check(reopened.fd()))
		return IndexedPreparation::InvalidSource;
	return complete ? IndexedPreparation::Complete : IndexedPreparation::Incomplete;
}

}
#endif
