// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cerrno>
#include <climits>
#include <cstdint>
#include <linux/magic.h>
#include <sys/ioctl.h>
#include <sys/vfs.h>
#if __has_include(<sys/pidfd.h>)
#include <sys/pidfd.h>
#endif

namespace DarlingServer::NativePidfd {
#if defined(PIDFD_GET_INFO) && defined(PIDFD_INFO_PID)
using Info = struct pidfd_info;
constexpr auto getInfo = PIDFD_GET_INFO;
constexpr auto pidMask = PIDFD_INFO_PID;
#else
// Linux PIDFD_INFO_SIZE_VER0 for hosts with older libc headers. The kernel
// accepts the original 64-byte request even when newer fields are available.
struct Info {
	uint64_t mask, cgroupid;
	uint32_t pid, tgid, ppid;
	unsigned char reserved[36];
};
static_assert(sizeof(Info) == 64);
constexpr auto getInfo = _IOWR(0xff, 11, Info);
constexpr uint64_t pidMask = 1;
#endif

inline int processId(const Info& info, int& pid, int expectedParent = 0) noexcept {
	if (!(info.mask & pidMask)) return -EPROTO;
	if (!info.pid || info.pid > INT_MAX || info.pid != info.tgid) return -ESTALE;
	// PIDFD_INFO_PID includes PPID in the caller's PID namespace.
	if (expectedParent && info.ppid != static_cast<uint32_t>(expectedParent)) return -ESTALE;
	pid = static_cast<int>(info.pid);
	return 0;
}

// Never issue an ioctl on an arbitrary incoming SCM_RIGHTS descriptor.
// Only pre-pidfs kernels and unsupported pidfs commands use fdinfo.
inline int query(int fd, int& pid, int expectedParent = 0) noexcept {
	struct statfs fs{};
	if (fstatfs(fd, &fs)) return -errno;
	if (fs.f_type == ANON_INODE_FS_MAGIC) return -ENOTTY;
#ifdef PID_FS_MAGIC
	constexpr auto pidfs = PID_FS_MAGIC;
#else
	constexpr auto pidfs = 0x50494446;
#endif
	if (fs.f_type != pidfs) return -ESTALE;
	Info info{};
	info.mask = pidMask;
	int result;
	do { result = ioctl(fd, getInfo, &info); } while (result < 0 && errno == EINTR);
	if (result < 0) return -errno;
	return processId(info, pid, expectedParent);
}
}
