// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cerrno>
#include <fcntl.h>
#include <linux/magic.h>
#include <sys/stat.h>
#include <sys/vfs.h>

namespace DarlingServer {
// Inspect a pinned description in the private mount namespace. The
// supervisor creates replicas with mode 0600 and the multiplexer with 0666.
inline int sessionReplicaStatus(int fd, int flags, uid_t owner) noexcept {
	if (!owner || owner == uid_t(-1) || (flags & (O_PATH | O_ACCMODE)) != O_RDWR) return -EPERM;
	struct stat info{}, session{}, host{};
	struct statfs fs{};
	if (fstat(fd, &info) || fstatfs(fd, &fs)) return -errno;
	if (!S_ISCHR(info.st_mode) || info.st_uid != owner || (info.st_mode & 0777) != 0600 ||
			fs.f_type != DEVPTS_SUPER_MAGIC) return -EPERM;
	if (lstat("/run/darling/pts", &session) || lstat("/dev/pts", &host)) return -errno;
	if (!S_ISDIR(session.st_mode) || session.st_uid || (session.st_mode & 0022) ||
			session.st_dev == host.st_dev || info.st_dev != session.st_dev) return -EPERM;
	return 0;
}
}
