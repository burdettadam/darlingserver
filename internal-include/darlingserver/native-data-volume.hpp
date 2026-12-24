// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef DARLINGSERVER_NATIVE_DATA_VOLUME_HPP
#define DARLINGSERVER_NATIVE_DATA_VOLUME_HPP
#include <darlingserver/utility.hpp>
#include <cerrno>
#include <cstring>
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
inline int selectRegistered(int prefix, uid_t uid, gid_t gid, const char* suffix, FD& output) {
	FD selections(open("/run/darling-volumes", O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC));
	if (selections.fd() < 0) return errno == ENOENT ? 0 : -errno;
	struct stat parent{}, identity{};
	if (fstat(selections.fd(), &parent) || fstat(prefix, &identity)) return -errno;
	if (parent.st_uid || parent.st_gid || (parent.st_mode & 07777) != 0700) return -EPERM;
	const auto key = std::to_string(uid) + "-" + std::to_string(identity.st_dev) + "-" + std::to_string(identity.st_ino) + suffix;
	FD source(openat(selections.fd(), key.c_str(), O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC));
	if (source.fd() < 0) return errno == ENOENT ? 0 : -errno;
	if (!uid || !gid || identity.st_uid != uid) return -EPERM;
	struct statx st{};
	if (statx(source.fd(), "", AT_EMPTY_PATH, STATX_BASIC_STATS, &st)) return -errno;
	if (!(st.stx_attributes & STATX_ATTR_MOUNT_ROOT) || st.stx_uid != (*suffix ? 0 : uid) || st.stx_gid != (*suffix ? 0 : gid) ||
		(st.stx_mode & 07777) != 0700) return -EPERM;
	struct statvfs fs{};
	if (fstatvfs(source.fd(), &fs)) return -errno;
	constexpr auto required = ST_NOSUID | ST_NODEV | ST_NOEXEC;
	if ((fs.f_flag & required) != required || (fs.f_flag & ST_RDONLY)) return -EPERM;
	output = std::move(source);
	return 0;
}

inline int select(int prefix, uid_t uid, gid_t gid, FD& output) {
	return selectRegistered(prefix, uid, gid, "", output);
}

// Run the destination lookup with the ordinary launcher's IDs. No symlink,
// mount crossing or cached textual path is used for the final attachment.
inline int openBeneath(int merged, const char* path, int flags, bool mounted, FD& output) {
	struct open_how how{};
	how.flags = flags | O_CLOEXEC;
	how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | (mounted ? 0 : RESOLVE_NO_XDEV);
	int fd = static_cast<int>(syscall(SYS_openat2, merged, path, &how, sizeof(how)));
	if (fd < 0) return -errno;
	output = FD(fd);
	return 0;
}

inline int destination(int merged, FD& output, bool mounted = false) {
	return openBeneath(merged, "Volumes/DarlingData", O_RDONLY | O_DIRECTORY, mounted, output);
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
inline int cloneOnto(int source, int target) {
	FD tree(static_cast<int>(syscall(SYS_open_tree, source, "", OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH)));
	if (tree.fd() < 0) return -errno;
	if (syscall(SYS_move_mount, tree.fd(), "", target, "", MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH))
		return -errno;
	return 0;
}

inline int attach(int source, int target) {
	if (int error = emptyDirectory(target)) return error;
	return cloneOnto(source, target);
}

inline int verify(int source, int actual) {
	struct stat expected{}, observed{};
	if (fstat(source, &expected) || fstat(actual, &observed)) return -errno;
	return expected.st_dev == observed.st_dev && expected.st_ino == observed.st_ino &&
		expected.st_uid == observed.st_uid && expected.st_gid == observed.st_gid ? 0 : -ESTALE;
}
// Only the administrator chooses the leaf names, via the root-private
// registration directory. There is no recursive merge or guest policy file.
enum class AccountTree { Homes, Services, PublicAccounts };

inline bool validLeaf(const std::string& name) {
	return !name.empty() && name.size() <= 255 && name.front() != '.' &&
		name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.") == std::string::npos;
}

// A direct fixture can already contain the installed public service.
// Reopen only pinned regular files, never a new lookup in the mutable prefix.
// The administrator's file is always the source of the mounted policy.
inline int serviceSlot(int source, int target, uid_t uid) {
	struct stat policy{}, slot{};
	if (fstat(source, &policy) || fstat(target, &slot)) return -errno;
	if (!S_ISREG(slot.st_mode) || slot.st_uid != uid || slot.st_nlink != 1 ||
		!S_ISREG(policy.st_mode) || policy.st_size <= 0) return -EPERM;
	if (!slot.st_size) return 0;
	if ((slot.st_mode & 07777) != 0644 || slot.st_size != policy.st_size ||
		slot.st_size > 65536) return -ENOTEMPTY;
	auto reopen = [](int fd) {
		return open(("/proc/self/fd/" + std::to_string(fd)).c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	};
	FD installed(reopen(target));
	if (installed.fd() < 0) return -errno;
	FD trusted(reopen(source));
	if (trusted.fd() < 0) return -errno;
	char a[4096], b[4096];
	for (off_t pos = 0; pos <= slot.st_size;) {
		ssize_t n = pread(installed.fd(), a, sizeof(a), pos);
		if (n < 0) return -errno;
		ssize_t m = pread(trusted.fd(), b, sizeof(b), pos);
		if (m < 0) return -errno;
		if (n != m || std::memcmp(a, b, n)) return -ENOTEMPTY;
		if (!n) return pos == slot.st_size ? 0 : -ESTALE;
		pos += n;
	}
	return -ESTALE;
}

template<class Lookup>
int attachAccounts(int prefix, uid_t uid, gid_t gid, AccountTree kind, Lookup lookup) {
	const bool homes = kind == AccountTree::Homes;
	const bool accounts = kind == AccountTree::PublicAccounts;
	const char* suffix = homes ? ".homes" : accounts ? ".accounts" : ".pam";
	FD directory;
	if (int error = selectRegistered(prefix, uid, gid, suffix, directory)) return error;
	if (directory.fd() < 0) return 0;
	auto closeDir = [](DIR* d) { closedir(d); };
	std::unique_ptr<DIR, decltype(closeDir)> entries(fdopendir(directory.fd()), closeDir);
	if (!entries) return -errno;
	directory.extract();
	unsigned count = 0;
	for (;;) {
		errno = 0;
		const auto* entry = readdir(entries.get());
		if (!entry) return errno ? -errno : count ? 0 : -ENODATA;
		std::string name(entry->d_name);
		if (name == "." || name == "..") continue;
		if (!validLeaf(name)) return -EINVAL;
		if (accounts && name != "passwd" && name != "group") return -EPERM;
		if (++count > 256) return -E2BIG;
		FD source, target, actual;
		if (int error = openBeneath(dirfd(entries.get()), name.c_str(), O_PATH, false, source)) return error;
		struct stat st{};
		if (fstat(source.fd(), &st)) return -errno;
		if (homes) {
			if (!S_ISDIR(st.st_mode) || (st.st_mode & 07777) != 0700 || !st.st_uid || !st.st_gid)
				return -EPERM;
		} else if (!S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_uid || st.st_gid ||
			(st.st_mode & 07777) != 0644 || !st.st_size) return -EPERM;
		const auto path = (homes ? "Users/" : accounts ? "private/etc/" : "private/etc/pam.d/") + name;
		if (int error = lookup(path.c_str(), homes ? O_RDONLY | O_DIRECTORY : O_PATH, false, target))
			return error;
		struct stat slot{};
		if (fstat(target.fd(), &slot)) return -errno;
		if (slot.st_uid != uid || (accounts && !slot.st_size)) return -EPERM;
		if (homes) {
			if (int error = emptyDirectory(target.fd())) return error;
		} else if (int error = serviceSlot(source.fd(), target.fd(), uid)) return error;
		if (int error = cloneOnto(source.fd(), target.fd())) return error;
		if (int error = lookup(path.c_str(), O_PATH, true, actual)) return error;
		if (int error = verify(source.fd(), actual.fd())) return error;
	}
}
}
#endif
