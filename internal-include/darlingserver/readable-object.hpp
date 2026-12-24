#ifndef _DARLINGSERVER_READABLE_OBJECT_HPP_
#define _DARLINGSERVER_READABLE_OBJECT_HPP_

#include <darlingserver/filesystem-object.hpp>
#include <cstddef>
#include <cstdint>

namespace DarlingServer::Filesystem {

// A held, read-only regular file. This reference preserves the opened object,
// not immutable contents, guest ownership, execution permission or image trust.
// In particular, native mode/owner observations never authorize guest set-ID.
class ReadableObject {
private:
	Object _object;

public:
	ReadableObject() = default;
	ReadableObject(ReadableObject&&) noexcept = default;
	ReadableObject& operator=(ReadableObject&&) noexcept = default;
	ReadableObject(const ReadableObject&) = delete;
	ReadableObject& operator=(const ReadableObject&) = delete;

	// Duplicate a borrowed descriptor; never reopen its pathname or upgrade
	// access. The caller keeps it open until pin returns. O_PATH, writable
	// descriptions and nonregular objects return -EINVAL. Native errors and
	// unavailable required metadata remain errors. Failure preserves output.
	static int pin(int borrowedReadFd, ReadableObject& output);

	// Fresh native observations of the held file; mutable fields need not be
	// sampled atomically. Failure preserves output.
	int nativeMetadata(NativeMetadata& output) const;

	// Compare mount/device/inode only while both references remain held.
	// The other description need not be readable. This is neither a durable
	// object key nor a claim of equal or immutable file contents.
	int matches(int borrowedFd, bool& output) const;

	// Already pinned on both sides. Report -ESTALE for a different object.
	int verifyPinned(const ReadableObject& presented) const;

	// One native positioned read; short reads and EOF are successful. It does
	// not change the shared open-file offset. bytesRead changes only on success.
	// Unrepresentable native count/offset returns -EOVERFLOW; a null buffer
	// with nonzero capacity returns -EFAULT. Native I/O errors are preserved.
	int readAt(void* buffer, size_t capacity, uint64_t offset, size_t& bytesRead) const;

	// Borrowed while this object lives. Do not close, replace or change its
	// descriptor flags. The reference is read-only and close-on-exec; a caller
	// arranging an explicit transfer must retain ownership for its full use.
	int descriptor() const;
};

}
#endif
