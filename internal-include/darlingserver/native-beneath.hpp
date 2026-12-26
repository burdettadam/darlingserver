// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cerrno>
#include <fcntl.h>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace DarlingServer::NativePath {
inline int beneath(int parent, const char* name, int flags, bool sameMount = true) {
#if !defined(SYS_openat2)
	(void)parent; (void)name; (void)flags; (void)sameMount; return -ENOSYS;
#else
	struct open_how how{};
	how.flags = flags | O_NOFOLLOW | O_CLOEXEC;
	how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
	if (sameMount) how.resolve |= RESOLVE_NO_XDEV;
	int fd = syscall(SYS_openat2, parent, name, &how, sizeof(how));
	return fd < 0 ? -errno : fd;
#endif
}
}
