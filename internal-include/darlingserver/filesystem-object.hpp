#ifndef _DARLINGSERVER_FILESYSTEM_OBJECT_HPP_
#define _DARLINGSERVER_FILESYSTEM_OBJECT_HPP_

#include <darlingserver/utility.hpp>
#include <cstdint>

namespace DarlingServer::Filesystem {

// Native observations only. These are not guest owners, an authorization
// decision, or a persistent object key. A later query can observe a change.
struct NativeMetadata {
	uint64_t mountId;
	uint64_t inode;
	uint64_t size;
	uint32_t deviceMajor;
	uint32_t deviceMinor;
	uint32_t owner;
	uint32_t group;
	uint32_t links;
	uint16_t mode;
	bool mountRootKnown;
	bool mountRoot;
};

// Compare live references only. This does not certify contents or ownership.
inline bool sameNativeIdentity(const NativeMetadata& a, const NativeMetadata& b) {
	return a.mountId == b.mountId && a.deviceMajor == b.deviceMajor && a.deviceMinor == b.deviceMinor && a.inode == b.inode;
}

// An internal server-owned reference, independent of a client's descriptor
// number after pin() succeeds. The caller must keep the borrowed input open
// until it is duplicated. Owning a reference does not grant access rights.
class Object {
private:
	FD _descriptor;
	explicit Object(FD&& descriptor);
	static int fromOwned(FD&& descriptor, Object& output);
	friend class MountDomain;

public:
	Object() = default;
	Object(Object&&) = default;
	Object& operator=(Object&& other);
	Object(const Object&) = delete;
	Object& operator=(const Object&) = delete;

	// All operations return zero or a negative native errno. Failure leaves
	// output unchanged; pin duplicates rather than consuming borrowedFd.
	static int pin(int borrowedFd, Object& output);
	int metadata(NativeMetadata& output) const;

	// Borrowed only while this Object lives. Do not close or replace it.
	int descriptor() const;
};

enum class FinalSymlink { Follow, NoFollow };

// A reference to a complete mounted filesystem. capture() accepts only a
// directory the kernel identifies as a mount root. It neither registers the
// mount as guest-managed nor identifies a storage backend. Trusted startup
// registration and guest policy remain responsibilities of the future broker.
// In particular, a plain copied prefix is not its own mount domain.
class MountDomain {
private:
	Object _root;

public:
	MountDomain() = default;
	MountDomain(MountDomain&&) = default;
	MountDomain& operator=(MountDomain&&) = default;
	MountDomain(const MountDomain&) = delete;
	MountDomain& operator=(const MountDomain&) = delete;

	static int capture(int borrowedRootFd, MountDomain& output);
	int contains(const Object& object, bool& output) const;

	// Resolve an existing relative name beneath a pinned directory on this
	// mount. Never cross a mount, resolve magic links, or fall back to a less
	// constrained lookup. Absolute names and escaping symlinks/.. fail.
	// This is native resolution, not the guest's case/absolute-symlink rules.
	// No mutation, credential change, guest owner projection, or access grant
	// occurs here. The future broker must use Process credentials and keep
	// its authorization and operation attached to this same resolved object.
	int openAt(const Object& directory, const char* relativePath,
		FinalSymlink finalSymlink, Object& output) const;
	const Object& root() const;
};

}
#endif
