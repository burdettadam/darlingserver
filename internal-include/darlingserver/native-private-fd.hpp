// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/utility.hpp>
#include <cerrno>
#include <fcntl.h>

namespace DarlingServer {
// Keep a private open description out of the host's standard slots.
// Ownership stays with the caller on error. The original is closed only
// after the kernel has installed the close-on-exec duplicate.
inline int moveAboveStdio(FD& owned) noexcept {
	if (owned.fd() < 0) return -EBADF;
	if (owned.fd() >= 3) return 0;
	int copy;
	do { copy = fcntl(owned.fd(), F_DUPFD_CLOEXEC, 3); } while (copy < 0 && errno == EINTR);
	if (copy < 0) return -errno;
	owned = FD(copy);
	return 0;
}
}
