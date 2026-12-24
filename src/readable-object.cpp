#include <darlingserver/readable-object.hpp>

#include <cerrno>
#include <fcntl.h>
#include <limits>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace DarlingServer::Filesystem {

int ReadableObject::pin(int borrowedReadFd, ReadableObject& output) {
	ReadableObject candidate;
	int error = Object::pin(borrowedReadFd, candidate._object);
	if (error < 0) return error;
	int flags = fcntl(candidate.descriptor(), F_GETFL);
	if (flags < 0) return -errno;
#ifndef O_PATH
	(void)output;
	return -ENOTSUP;
#else
	if ((flags & O_PATH) || (flags & O_ACCMODE) != O_RDONLY) return -EINVAL;
	NativeMetadata metadata{};
	error = candidate.nativeMetadata(metadata);
	if (error < 0) return error;
	if (!S_ISREG(metadata.mode)) return -EINVAL;
	output = std::move(candidate);
	return 0;
#endif
}

int ReadableObject::nativeMetadata(NativeMetadata& output) const {
	return _object.metadata(output);
}

static bool sameObject(const NativeMetadata& heldMetadata, const NativeMetadata& otherMetadata) {
	return heldMetadata.mountId == otherMetadata.mountId &&
		heldMetadata.deviceMajor == otherMetadata.deviceMajor &&
		heldMetadata.deviceMinor == otherMetadata.deviceMinor &&
		heldMetadata.inode == otherMetadata.inode;
}

int ReadableObject::verifyPinned(const ReadableObject& presented) const {
	NativeMetadata held{}, other{};
	if (int error = nativeMetadata(held)) return error;
	if (int error = presented.nativeMetadata(other)) return error;
	return sameObject(held, other) ? 0 : -ESTALE;
}

int ReadableObject::matches(int borrowedFd, bool& output) const {
	NativeMetadata heldMetadata{}, otherMetadata{};
	int error = nativeMetadata(heldMetadata);
	if (error < 0) return error;
	Object other;
	error = Object::pin(borrowedFd, other);
	if (error < 0) return error;
	error = other.metadata(otherMetadata);
	if (error < 0) return error;
	output = sameObject(heldMetadata, otherMetadata);
	return 0;
}

int ReadableObject::readAt(void* buffer, size_t capacity, uint64_t offset, size_t& bytesRead) const {
	if (descriptor() < 0) return -EBADF;
	if (capacity > static_cast<size_t>(std::numeric_limits<ssize_t>::max()) ||
		offset > static_cast<uint64_t>(std::numeric_limits<off_t>::max())) return -EOVERFLOW;
	if (capacity && !buffer) return -EFAULT;
	ssize_t result = pread(descriptor(), buffer, capacity, static_cast<off_t>(offset));
	if (result < 0) return -errno;
	bytesRead = static_cast<size_t>(result);
	return 0;
}

int ReadableObject::descriptor() const {
	return _object.descriptor();
}

}
