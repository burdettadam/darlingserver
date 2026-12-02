#include <darlingserver/filesystem-object.hpp>

#include <cerrno>
#include <fcntl.h>
#if defined(__has_include)
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#endif
#endif
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>

namespace DarlingServer::Filesystem {

Object::Object(FD&& descriptor): _descriptor(std::move(descriptor)) {}

Object& Object::operator=(Object&& other) {
	if (this != &other) _descriptor = std::move(other._descriptor);
	return *this;
}

int Object::descriptor() const {
	return _descriptor.fd();
}

int Object::metadata(NativeMetadata& output) const {
	(void)output; // Builds without statx declarations still return a native error.
	if (descriptor() < 0) return -EBADF;
#if !defined(SYS_statx)
	return -ENOSYS;
#elif !defined(STATX_TYPE) || !defined(STATX_MODE) || !defined(STATX_NLINK) || \
	!defined(STATX_UID) || !defined(STATX_GID) || !defined(STATX_INO) || \
	!defined(STATX_SIZE) || !defined(STATX_MNT_ID) || !defined(AT_EMPTY_PATH)
	return -ENOTSUP;
#else
	constexpr unsigned requested = STATX_TYPE | STATX_MODE | STATX_NLINK |
		STATX_UID | STATX_GID | STATX_INO | STATX_SIZE | STATX_MNT_ID;
	struct statx data{};
	if (syscall(SYS_statx, descriptor(), "", AT_EMPTY_PATH, requested, &data) < 0)
		return -errno;
	if ((data.stx_mask & requested) != requested) return -ENOTSUP;
	NativeMetadata candidate{};
	candidate.mountId = data.stx_mnt_id;
	candidate.inode = data.stx_ino;
	candidate.size = data.stx_size;
	candidate.deviceMajor = data.stx_dev_major;
	candidate.deviceMinor = data.stx_dev_minor;
	candidate.owner = data.stx_uid;
	candidate.group = data.stx_gid;
	candidate.links = data.stx_nlink;
	candidate.mode = data.stx_mode;
#ifdef STATX_ATTR_MOUNT_ROOT
	candidate.mountRootKnown = (data.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT) != 0;
	candidate.mountRoot = candidate.mountRootKnown &&
		(data.stx_attributes & STATX_ATTR_MOUNT_ROOT) != 0;
#endif
	output = candidate;
	return 0;
#endif
}

int Object::fromOwned(FD&& descriptor, Object& output) {
	Object candidate(std::move(descriptor));
	NativeMetadata metadata{};
	int error = candidate.metadata(metadata);
	if (error < 0) return error;
	output = std::move(candidate);
	return 0;
}

int Object::pin(int borrowedFd, Object& output) {
	int ownedFd = fcntl(borrowedFd, F_DUPFD_CLOEXEC, 0);
	if (ownedFd < 0) return -errno;
	return fromOwned(FD(ownedFd), output);
}

int MountDomain::capture(int borrowedRootFd, MountDomain& output) {
	MountDomain candidate;
	int error = Object::pin(borrowedRootFd, candidate._root);
	if (error < 0) return error;
	NativeMetadata metadata{};
	error = candidate._root.metadata(metadata);
	if (error < 0) return error;
	if (!S_ISDIR(metadata.mode)) return -ENOTDIR;
	if (!metadata.mountRootKnown) return -ENOTSUP;
	if (!metadata.mountRoot) return -EINVAL;
	output = std::move(candidate);
	return 0;
}

int MountDomain::contains(const Object& object, bool& output) const {
	NativeMetadata rootMetadata{}, objectMetadata{};
	int error = _root.metadata(rootMetadata);
	if (error < 0) return error;
	error = object.metadata(objectMetadata);
	if (error < 0) return error;
	// Both references stay open throughout the comparison. This mount ID is
	// never persisted or reused after its pinned root is released.
	output = rootMetadata.mountId == objectMetadata.mountId;
	return 0;
}

int MountDomain::openAt(const Object& directory, const char* relativePath,
	FinalSymlink finalSymlink, Object& output) const {
	(void)output; // The declaration-unavailable build leaves output untouched.
	if (!relativePath) return -EFAULT;
	if (finalSymlink != FinalSymlink::Follow && finalSymlink != FinalSymlink::NoFollow)
		return -EINVAL;
	bool member;
	int error = contains(directory, member);
	if (error < 0) return error;
	if (!member) return -EXDEV;
#if !defined(SYS_openat2)
	return -ENOSYS;
#elif !defined(RESOLVE_BENEATH) || !defined(RESOLVE_NO_MAGICLINKS) || !defined(RESOLVE_NO_XDEV)
	return -ENOTSUP;
#else
	struct open_how how{};
	how.flags = O_PATH | O_CLOEXEC;
	if (finalSymlink == FinalSymlink::NoFollow) how.flags |= O_NOFOLLOW;
	how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
	int opened = syscall(SYS_openat2, directory.descriptor(), relativePath, &how, sizeof(how));
	if (opened < 0) return -errno;
	Object candidate;
	error = Object::fromOwned(FD(opened), candidate);
	if (error < 0) return error;
	error = contains(candidate, member);
	if (error < 0) return error;
	if (!member) return -EXDEV;
	output = std::move(candidate);
	return 0;
#endif
}

const Object& MountDomain::root() const {
	return _root;
}

}
