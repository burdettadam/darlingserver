// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cerrno>
#include <climits>
#include <cstdint>
#include <linux/magic.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/vfs.h>
#if __has_include(<sys/pidfd.h>)
#include <sys/pidfd.h>
#endif

namespace DarlingServer::NativePidfd {
#if defined(PIDFD_GET_INFO) && defined(PIDFD_INFO_PID) && defined(PIDFD_INFO_CREDS)
using Info = struct pidfd_info;
constexpr auto getInfo = PIDFD_GET_INFO;
constexpr auto pidMask = PIDFD_INFO_PID;
constexpr auto credsMask = PIDFD_INFO_CREDS;
#else
// Linux PIDFD_INFO_SIZE_VER0 for hosts with older libc headers. The kernel
// accepts the original 64-byte request even when newer fields are available.
struct Info {
	uint64_t mask, cgroupid;
	uint32_t pid, tgid, ppid;
	uint32_t ruid, rgid, euid, egid, suid, sgid, fsuid, fsgid;
	unsigned char reserved[4];
};
static_assert(sizeof(Info) == 64);
constexpr auto getInfo = _IOWR(0xff, 11, Info);
constexpr uint64_t pidMask = 1;
constexpr uint64_t credsMask = 1 << 1;
#endif

inline int processId(const Info& info, int& pid, int expectedParent = 0) noexcept {
	if (!(info.mask & pidMask)) return -EPROTO;
	if (!info.pid || info.pid > INT_MAX || info.pid != info.tgid) return -ESTALE;
	// PIDFD_INFO_PID includes PPID in the caller's PID namespace.
	if (expectedParent && info.ppid != static_cast<uint32_t>(expectedParent)) return -ESTALE;
	pid = static_cast<int>(info.pid);
	return 0;
}

// A point-in-time consistency check for an ordinary non-set-ID process.
// This does not prove who sent a request or authorize a launch.
inline int checkOrdinaryIds(const Info& info, int expectedPid, uid_t uid, gid_t gid) noexcept {
	int pid;
	if (int error = processId(info, pid)) return error;
	if (pid != expectedPid) return -ESTALE;
	if (!(info.mask & credsMask)) return -EPROTO;
	if (!uid || !gid || uid == static_cast<uid_t>(-1) || gid == static_cast<gid_t>(-1)) return -EINVAL;
	if (info.ruid != uid || info.euid != uid || info.suid != uid || info.fsuid != uid ||
		info.rgid != gid || info.egid != gid || info.sgid != gid || info.fsgid != gid) return -EPERM;
	return 0;
}

// Never issue an ioctl on an arbitrary incoming SCM_RIGHTS descriptor.
inline int readInfo(int fd, uint64_t mask, Info& output) noexcept {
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
	info.mask = mask;
	int result;
	do { result = ioctl(fd, getInfo, &info); } while (result < 0 && errno == EINTR);
	if (result < 0) return -errno;
	output = info;
	return 0;
}

inline int query(int fd, int& pid, int expectedParent = 0) noexcept {
	Info info{};
	if (int error = readInfo(fd, pidMask, info)) return error;
	return processId(info, pid, expectedParent);
}
// Require parentage and all real/effective/saved/filesystem IDs in one
// kernel snapshot. A process handle alone cannot attest to the native role.
inline int checkDirectIdentity(int fd, int parent, int child, uid_t uid, gid_t gid) noexcept {
	if (parent <= 0 || child <= 1 || child == parent) return -EINVAL;
	Info info{};
	if (int error = readInfo(fd, pidMask | credsMask, info)) return error;
	if (int error = checkOrdinaryIds(info, child, uid, gid)) return error;
	return info.ppid == static_cast<uint32_t>(parent) ? 0 : -ESTALE;
}
}
