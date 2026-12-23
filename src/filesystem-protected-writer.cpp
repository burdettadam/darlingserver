// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/filesystem-protected-writer.hpp>
#include <darlingserver/protected-installation.hpp>
#include <cerrno>
#include <fcntl.h>
#include <new>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace DarlingServer::Filesystem::Records {
namespace {
int writerStatus(const WriterIdentity& identity) {
	if (!identity.writerUid || !identity.writerGid || !identity.guestUid || !identity.guestGid ||
		identity.writerUid == static_cast<uid_t>(-1) || identity.guestUid == static_cast<uid_t>(-1) ||
		identity.writerGid == static_cast<gid_t>(-1) || identity.guestGid == static_cast<gid_t>(-1) ||
		identity.writerUid == identity.guestUid || identity.writerGid == identity.guestGid ||
		geteuid() != identity.writerUid || getegid() != identity.writerGid) return -EPERM;
	// ProtectedInstallation checks full real/effective/saved and filesystem
	// IDs, empty capability sets and identity-mapped native namespaces.
	if (int error = ProtectedInstallation::environment()) return error;
	if (getgroups(0, nullptr) != 0 || prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 ||
		prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0) return -EPERM;
	struct stat user{}, mount{};
	if (stat("/proc/self/ns/user", &user) != 0 || stat("/proc/self/ns/mnt", &mount) != 0) return -errno;
	if (!identity.userNamespaceInode || !identity.mountNamespaceInode ||
		static_cast<uint64_t>(user.st_dev) != identity.userNamespaceDevice ||
		static_cast<uint64_t>(user.st_ino) != identity.userNamespaceInode ||
		static_cast<uint64_t>(mount.st_dev) != identity.mountNamespaceDevice ||
		static_cast<uint64_t>(mount.st_ino) != identity.mountNamespaceInode) return -EPERM;
	return 0;
}
int pinLeaf(const Object& parent, const std::string& name, const WriterIdentity& identity, Object& output) {
	FD fd(openat(parent.descriptor(), name.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (fd.fd() < 0) return -errno;
	Object candidate;
	if (int error = Object::pin(fd.fd(), candidate)) return error;
	NativeMetadata p{}, d{};
	if (int error = parent.metadata(p)) return error;
	if (int error = candidate.metadata(d)) return error;
	if (d.mountId != p.mountId) return -EXDEV;
	if (!S_ISDIR(d.mode) || (d.mode & 07777) != 0700 ||
		d.owner != identity.writerUid || d.group != identity.writerGid) return -EPERM;
	if (int error = ProtectedInstallation::unmappedMount(candidate.descriptor())) return error;
	output = std::move(candidate); return 0;
}
int same(const Object& a, const Object& b) {
	NativeMetadata x{}, y{};
	if (int error = a.metadata(x)) return error;
	if (int error = b.metadata(y)) return error;
	return sameNativeIdentity(x, y) ? 0 : -ESTALE;
}
}

int ProtectedWriterStore::open(const char* absoluteParent, const std::string& leaf,
	const WriterIdentity& identity, bool fresh, ProtectedWriterStore& output) {
	if (output._pid > 0) return -EBUSY;
	if (int error = writerStatus(identity)) return error;
	if (!absoluteParent || !validName(leaf)) return -EINVAL;
	try {
		ProtectedWriterStore candidate;
		candidate._identity = identity; candidate._pid = getpid();
		candidate._parentPath = absoluteParent; candidate._leaf = leaf;
		if (int error = ProtectedInstallation::openDirectory(absoluteParent, candidate._parent)) return error;
		if (int error = pinLeaf(candidate._parent, leaf, identity, candidate._directory)) return error;
		// The ordinary store implementation is reused under the separate native
		// writer identity, with no change to its format or fault interfaces.
		if (int error = Store::openAt(candidate._directory.descriptor(), fresh, {}, candidate._store)) return error;
		if (int error = candidate.status()) return error;
		output = std::move(candidate); return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int ProtectedWriterStore::status() const {
	if (_pid <= 0 || _pid != getpid()) return -EPERM;
	if (_poisoned) return -ESTALE;
	if (int error = writerStatus(_identity)) return error;
	// Reopen the exact configured root-controlled chain and prove that the
	// original retained parent and writer directory are still named there.
	Object parent, directory;
	if (int error = ProtectedInstallation::openDirectory(_parentPath.c_str(), parent)) return error;
	if (int error = same(_parent, parent)) return error;
	if (int error = pinLeaf(parent, _leaf, _identity, directory)) return error;
	return same(_directory, directory);
}

int ProtectedWriterStore::read(Snapshot& output) {
	if (int error = status()) return error;
	Snapshot candidate;
	if (int error = _store.read(candidate)) return error;
	if (int error = status()) return error;
	output = std::move(candidate); return 0;
}

int ProtectedWriterStore::publish(const Snapshot& snapshot) {
	_renamed = false;
	if (int error = status()) return error;
	int error = _store.publish(snapshot);
	_renamed = _store.publicationRenamed();
	if (!error) error = status();
	if (error && _renamed) _poisoned = true;
	return error;
}

}
