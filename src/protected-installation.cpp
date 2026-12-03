#include <darlingserver/protected-installation.hpp>

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <linux/mount.h>
#if defined(__has_include)
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#endif
#endif
#include <new>
#include <string>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/fsuid.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace DarlingServer::Filesystem {
namespace {

int openAt(int parent, const char* name, int flags, bool sameMount) {
#if !defined(SYS_openat2)
	(void)parent; (void)name; (void)flags; (void)sameMount;
	return -ENOSYS;
#elif !defined(RESOLVE_BENEATH) || !defined(RESOLVE_NO_SYMLINKS) || !defined(RESOLVE_NO_MAGICLINKS) || !defined(RESOLVE_NO_XDEV)
	(void)parent; (void)name; (void)flags; (void)sameMount;
	return -ENOTSUP;
#else
	struct open_how how{};
	how.flags = flags | O_CLOEXEC | O_NOFOLLOW;
	how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
	if (sameMount) how.resolve |= RESOLVE_NO_XDEV;
	int result = syscall(SYS_openat2, parent, name, &how, sizeof(how));
	return result < 0 ? -errno : result;
#endif
}

int readMap(int proc, const std::string& name) {
	int opened = openAt(proc, name.c_str(), O_RDONLY | O_NONBLOCK, true);
	if (opened < 0) return opened;
	FD fd(opened);
	char bytes[256];
	size_t used = 0;
	for (;;) {
		if (used == sizeof(bytes)) return -E2BIG;
		ssize_t count = read(fd.fd(), bytes + used, sizeof(bytes) - used);
		if (count < 0) { if (errno == EINTR) continue; return -errno; }
		if (!count) break;
		used += count;
	}
	return ProtectedInstallation::identityMap(std::string_view(bytes, used)) ? 0 : -ENOTSUP;
}

bool sameObject(const NativeMetadata& a, const NativeMetadata& b) {
	return a.mountId == b.mountId && a.deviceMajor == b.deviceMajor &&
		a.deviceMinor == b.deviceMinor && a.inode == b.inode;
}

bool componentValid(std::string_view part) {
	return !part.empty() && part != "." && part != ".." && part.find('\0') == std::string_view::npos;
}

}

bool ProtectedInstallation::identityMap(std::string_view bytes) noexcept {
	if (!bytes.empty() && bytes.back() == '\n') bytes.remove_suffix(1);
	if (bytes.find('\n') != std::string_view::npos || bytes.find('\r') != std::string_view::npos) return false;
	size_t at = 0;
	auto space = [](char c) { return c == ' ' || c == '\t'; };
	const std::string_view wanted[] = {"0", "0", "4294967295"};
	for (auto value : wanted) {
		while (at < bytes.size() && space(bytes[at])) ++at;
		size_t start = at;
		while (at < bytes.size() && !space(bytes[at])) ++at;
		if (bytes.substr(start, at - start) != value) return false;
	}
	while (at < bytes.size() && space(bytes[at])) ++at;
	return at == bytes.size();
}

int ProtectedInstallation::environment() {
#if !defined(SYS_capget)
	return -ENOSYS;
#else
	uid_t real, effective, saved;
	if (getresuid(&real, &effective, &saved) < 0) return -errno;
	if (!real || real != effective || real != saved) return -EPERM;
	gid_t realGroup, effectiveGroup, savedGroup;
	if (getresgid(&realGroup, &effectiveGroup, &savedGroup) < 0) return -errno;
	if (realGroup != effectiveGroup || realGroup != savedGroup) return -EPERM;
	// The invalid all-ones IDs query the previous fs IDs without changing them.
	// Actual opens and AT_EACCESS must use the same ordinary identities.
	if (static_cast<uid_t>(setfsuid(static_cast<uid_t>(-1))) != effective ||
		static_cast<gid_t>(setfsgid(static_cast<gid_t>(-1))) != effectiveGroup) return -EPERM;
	struct __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
	struct __user_cap_data_struct capabilities[2]{};
	if (syscall(SYS_capget, &header, capabilities) < 0) return -errno;
	for (const auto& part : capabilities) {
		if (part.effective || part.permitted || part.inheritable) return -EPERM;
	}
	FD proc(open("/proc", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (proc.fd() < 0) return -errno;
	struct statfs filesystem{};
	if (fstatfs(proc.fd(), &filesystem) < 0) return -errno;
	if (filesystem.f_type != PROC_SUPER_MAGIC) return -ENOTSUP;
	// Read the kernel's self link without following it. The PID is relative to
	// this procfs mount, which need not share the caller's PID namespace.
	int opened = openAt(proc.fd(), "self", O_PATH, true);
	if (opened < 0) return opened;
	FD self(opened);
	char name[32];
	ssize_t count = readlinkat(self.fd(), "", name, sizeof(name));
	if (count < 0) return -errno;
	if (!count || static_cast<size_t>(count) == sizeof(name)) return -EINVAL;
	for (ssize_t i = 0; i < count; ++i) if (name[i] < '0' || name[i] > '9') return -EINVAL;
	try {
		std::string pid(name, count);
		int error = readMap(proc.fd(), pid + "/uid_map");
		return error < 0 ? error : readMap(proc.fd(), pid + "/gid_map");
	} catch (const std::bad_alloc&) { return -ENOMEM; }
#endif
}

int ProtectedInstallation::unmappedMount(int borrowedFd) {
#if !defined(SYS_statx) || !defined(SYS_statmount) || !defined(STATX_MNT_ID_UNIQUE) || !defined(STATMOUNT_MNT_BASIC) || !defined(MNT_ID_REQ_SIZE_VER0) || !defined(MOUNT_ATTR_IDMAP)
	(void)borrowedFd;
	return -ENOTSUP;
#else
	struct statx inode{};
	if (syscall(SYS_statx, borrowedFd, "", AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW,
		STATX_MNT_ID_UNIQUE, &inode) < 0) return -errno;
	if (!(inode.stx_mask & STATX_MNT_ID_UNIQUE)) return -ENOTSUP;
	struct mnt_id_req request{};
	request.size = MNT_ID_REQ_SIZE_VER0;
	request.mnt_id = inode.stx_mnt_id;
	request.param = STATMOUNT_MNT_BASIC;
	struct statmount mount{};
	if (syscall(SYS_statmount, &request, &mount, sizeof(mount), 0) < 0) return -errno;
	if (!(mount.mask & STATMOUNT_MNT_BASIC)) return -ENOTSUP;
	if (mount.mnt_id != inode.stx_mnt_id) return -ESTALE;
	return mount.mnt_attr & MOUNT_ATTR_IDMAP ? -ENOTSUP : 0;
#endif
}

int ProtectedInstallation::objectImpl(int borrowedFd, bool finalNode) {
	struct stat metadata{};
	if (fstat(borrowedFd, &metadata) < 0) return -errno;
	struct statfs filesystem{};
	if (fstatfs(borrowedFd, &filesystem) < 0) return -errno;
	// Visible uid/mode fields from FUSE or another delegated filesystem are
	// not evidence of host-root control. The measured initial backing target
	// is ext4; ext2/3/4 share this kernel magic and POSIX DAC/ACL semantics.
	// This is a necessary supported-source restriction, not a general mount-
	// owner attestation. In particular, do not admit overlay/network sources.
	if (filesystem.f_type != EXT4_SUPER_MAGIC) return -ENOTSUP;
	int error = unmappedMount(borrowedFd);
	if (error < 0) return error;
	if (metadata.st_uid != 0) return -EPERM;
	if (S_ISLNK(metadata.st_mode)) return 0;
	if (!S_ISDIR(metadata.st_mode) && !S_ISREG(metadata.st_mode)) return -EINVAL;
	// Permission to change directory contents is not permission to chmod/chown
	// its root-owned node. The caller still proved the actual parent strict.
	if (finalNode && S_ISDIR(metadata.st_mode)) return 0;
	if (metadata.st_mode & (S_IWGRP | S_IWOTH)) return -EPERM;
#if !defined(SYS_faccessat2) || !defined(AT_EMPTY_PATH)
	return -ENOSYS;
#else
	if (syscall(SYS_faccessat2, borrowedFd, "", W_OK, AT_EMPTY_PATH | AT_EACCESS) == 0) return -EPERM;
	// An unknown access-check failure is not proof of denied write access.
	return errno == EACCES || errno == EROFS ? 0 : -errno;
#endif
}

int ProtectedInstallation::object(int borrowedFd) { return objectImpl(borrowedFd, false); }
int ProtectedInstallation::declaredNode(int borrowedFd) { return objectImpl(borrowedFd, true); }

int ProtectedInstallation::directoryHierarchy(int borrowedDirectory) {
	if (borrowedDirectory < 0) return -EBADF;
	try {
		Object current;
		int error = Object::pin(borrowedDirectory, current);
		if (error < 0) return error;
		std::vector<Object> ancestors;
		for (size_t depth = 0; depth < 256; ++depth) {
			NativeMetadata child{};
			error = current.metadata(child);
			if (error < 0) return error;
			if (!S_ISDIR(child.mode)) return -ENOTDIR;
			error = object(current.descriptor());
			if (error < 0) return error;
			FD parent(openat(current.descriptor(), "..", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
			if (parent.fd() < 0) return -errno;
			Object next;
			error = Object::pin(parent.fd(), next);
			if (error < 0) return error;
			NativeMetadata above{};
			error = next.metadata(above);
			if (error < 0) return error;
			if (sameObject(child, above)) return 0;
			ancestors.push_back(std::move(current));
			current = std::move(next);
		}
		return -ELOOP;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int ProtectedInstallation::openDirectory(const char* absolutePath, Object& output) {
	if (!absolutePath || absolutePath[0] != '/') return -EINVAL;
	size_t length = strnlen(absolutePath, 4096);
	if (length == 4096) return -ENAMETOOLONG;
	try {
		FD root(open("/", O_PATH | O_DIRECTORY | O_CLOEXEC));
		if (root.fd() < 0) return -errno;
		Object current;
		int error = Object::pin(root.fd(), current);
		if (error < 0) return error;
		std::vector<Object> ancestors;
		std::string_view path(absolutePath, length);
		for (size_t at = 1;;) {
			error = object(current.descriptor());
			if (error < 0) return error;
			while (at < path.size() && path[at] == '/') ++at;
			if (at == path.size()) { output = std::move(current); return 0; }
			if (ancestors.size() == 256) return -ELOOP;
			size_t end = path.find('/', at);
			if (end == std::string_view::npos) end = path.size();
			auto part = path.substr(at, end - at);
			if (!componentValid(part)) return -EINVAL;
			std::string name(part);
			int opened = openAt(current.descriptor(), name.c_str(), O_PATH | O_DIRECTORY, false);
			if (opened < 0) return opened;
			FD fd(opened);
			Object next;
			error = Object::pin(fd.fd(), next);
			if (error < 0) return error;
			ancestors.push_back(std::move(current));
			current = std::move(next);
			at = end;
		}
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int ProtectedInstallation::openObject(int borrowedDirectory, std::string_view relativePath, Object& output) {
	if (relativePath.empty() || relativePath.size() > 4095 || relativePath.front() == '/' || relativePath.back() == '/') return -EINVAL;
	try {
		Object current;
		int error = Object::pin(borrowedDirectory, current);
		if (error < 0) return error;
		std::vector<Object> parents;
		for (size_t at = 0;;) {
			error = object(current.descriptor());
			if (error < 0) return error;
			if (parents.size() == 64) return -ELOOP;
			size_t end = relativePath.find('/', at);
			bool final = end == std::string_view::npos;
			if (final) end = relativePath.size();
			auto part = relativePath.substr(at, end - at);
			if (!componentValid(part)) return -EINVAL;
			std::string name(part);
			int opened = openAt(current.descriptor(), name.c_str(), O_PATH | (final ? 0 : O_DIRECTORY), true);
			if (opened < 0) return opened;
			FD fd(opened);
			Object next;
			error = Object::pin(fd.fd(), next);
			if (error < 0) return error;
			if (final) {
				error = declaredNode(next.descriptor());
				if (error < 0) return error;
				output = std::move(next);
				return 0;
			}
			parents.push_back(std::move(current));
			current = std::move(next);
			at = end + 1;
		}
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

}
