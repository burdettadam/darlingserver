// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef DARLINGSERVER_NATIVE_DATA_VOLUME_HPP
#define DARLINGSERVER_NATIVE_DATA_VOLUME_HPP
#include <darlingserver/utility.hpp>
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <memory>
#include <string>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace DarlingServer::NativeDataVolume {
// A native administrator mounts a per-prefix data volume here. Neither the
// client nor the prefix supplies a source pathname or a mapping.
inline int select(int prefix, uid_t uid, gid_t gid, FD& output) {
	FD selections(open("/run/darling-volumes", O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC));
	if (selections.fd() < 0) return errno == ENOENT ? 0 : -errno;
	struct stat parent{}, identity{};
	if (fstat(selections.fd(), &parent) || fstat(prefix, &identity)) return -errno;
	if (parent.st_uid || parent.st_gid || (parent.st_mode & 07777) != 0700) return -EPERM;
	const auto key = std::to_string(uid) + "-" + std::to_string(identity.st_dev) + "-" + std::to_string(identity.st_ino);
	FD source(openat(selections.fd(), key.c_str(), O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC));
	if (source.fd() < 0) return errno == ENOENT ? 0 : -errno;
	if (!uid || !gid || identity.st_uid != uid) return -EPERM;
	struct statx st{};
	if (statx(source.fd(), "", AT_EMPTY_PATH, STATX_BASIC_STATS, &st)) return -errno;
	if (!(st.stx_attributes & STATX_ATTR_MOUNT_ROOT) || st.stx_uid != uid || st.stx_gid != gid ||
		(st.stx_mode & 07777) != 0700) return -EPERM;
	struct statvfs fs{};
	if (fstatvfs(source.fd(), &fs)) return -errno;
	constexpr auto required = ST_NOSUID | ST_NODEV | ST_NOEXEC;
	if ((fs.f_flag & required) != required || (fs.f_flag & ST_RDONLY)) return -EPERM;
	output = std::move(source);
	return 0;
}

// Run the destination lookup with the ordinary launcher's IDs. No symlink,
// mount crossing or cached textual path is used for the final attachment.
inline int destination(int merged, FD& output, bool mounted = false) {
	struct open_how how{};
	how.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
	how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | (mounted ? 0 : RESOLVE_NO_XDEV);
	int fd = static_cast<int>(syscall(SYS_openat2, merged, "Volumes/DarlingData", &how, sizeof(how)));
	if (fd < 0) return -errno;
	output = FD(fd);
	return 0;
}

inline int emptyDirectory(int fd) {
	FD copy(openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	if (copy.fd() < 0) return -errno;
	auto closeDir = [](DIR* d) { closedir(d); };
	std::unique_ptr<DIR, decltype(closeDir)> entries(fdopendir(copy.fd()), closeDir);
	if (!entries) return -errno;
	copy.extract();
	for (;;) {
		errno = 0;
		const auto* entry = readdir(entries.get());
		if (!entry) return -errno;
		const char* n = entry->d_name;
		if (n[0] != '.' || (n[1] && (n[1] != '.' || n[2]))) return -ENOTEMPTY;
	}
}

// Called only after the server has isolated mount propagation. A nonrecursive
// clone preserves the kernel idmap and excludes nested source mounts.
inline int attach(int source, int target) {
	if (int error = emptyDirectory(target)) return error;
	FD tree(static_cast<int>(syscall(SYS_open_tree, source, "", OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH)));
	if (tree.fd() < 0) return -errno;
	if (syscall(SYS_move_mount, tree.fd(), "", target, "", MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH))
		return -errno;
	return 0;
}

inline int verify(int source, int actual) {
	struct stat expected{}, observed{};
	if (fstat(source, &expected) || fstat(actual, &observed)) return -errno;
	return expected.st_dev == observed.st_dev && expected.st_ino == observed.st_ino &&
		expected.st_uid == observed.st_uid && expected.st_gid == observed.st_gid ? 0 : -ESTALE;
}
}
#endif
