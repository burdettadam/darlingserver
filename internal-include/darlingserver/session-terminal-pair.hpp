// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <darlingserver/native-beneath.hpp>
#include <darlingserver/utility.hpp>
#include <cstdio>
#include <linux/magic.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <utility>

namespace DarlingServer {
struct SessionTerminalPair {
	FD master, replica, pin;
	unsigned number = 0;
};

// Acquire all descriptions from the same private devpts before transferring ownership.
inline int openSessionTerminalPair(SessionTerminalPair& output) {
	if (output.master || output.replica || output.pin) return -EBUSY;
	const uid_t owner = getuid();
	if (!owner || owner != geteuid()) return -EPERM;

	FD root(open("/", O_CLOEXEC | O_PATH | O_DIRECTORY));
	if (!root) return -errno;
	int value = NativePath::beneath(root.fd(), "run/darling/pts", O_PATH | O_DIRECTORY, false);
	if (value < 0) return value;
	FD directory(value);
	struct stat location{}, host{};
	struct statfs filesystem{};
	if (fstatfs(directory.fd(), &filesystem) || fstat(directory.fd(), &location) ||
			lstat("/dev/pts", &host)) return -errno;
	if (filesystem.f_type != DEVPTS_SUPER_MAGIC || location.st_dev == host.st_dev ||
			location.st_uid || (location.st_mode & 0022)) return -EPERM;

	value = NativePath::beneath(directory.fd(), "ptmx", O_RDWR | O_NOCTTY | O_NONBLOCK);
	if (value < 0) return value;
	SessionTerminalPair pair;
	pair.master = FD(value);
	struct stat master{}, replica{}, pinned{};
	int lock = 0;
	if (fstat(pair.master.fd(), &master) || !S_ISCHR(master.st_mode) ||
			master.st_dev != location.st_dev || ioctl(pair.master.fd(), TIOCSPTLCK, &lock)) return -EPERM;
	pair.replica = FD(ioctl(pair.master.fd(), TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC));
	if (!pair.replica || fstat(pair.replica.fd(), &replica) || replica.st_dev != location.st_dev ||
			!S_ISCHR(replica.st_mode) || replica.st_uid != owner || (replica.st_mode & 0777) != 0600)
		return -EPERM;
	if (ioctl(pair.master.fd(), TIOCGPTN, &pair.number)) return -errno;

	char name[16]{};
	if (std::snprintf(name, sizeof(name), "%u", pair.number) <= 0) return -EINVAL;
	value = NativePath::beneath(directory.fd(), name, O_PATH);
	if (value < 0) return value;
	pair.pin = FD(value);
	if (fstat(pair.pin.fd(), &pinned) || pinned.st_dev != replica.st_dev || pinned.st_ino != replica.st_ino ||
			pinned.st_rdev != replica.st_rdev || pinned.st_mode != replica.st_mode ||
			pinned.st_uid != replica.st_uid || pinned.st_gid != replica.st_gid) return -ESTALE;

	output = std::move(pair);
	return 0;
}
}
