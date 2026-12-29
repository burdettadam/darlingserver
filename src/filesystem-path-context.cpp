#include <darlingserver/filesystem-path-context.hpp>
#include <cerrno>
#include <new>

namespace DarlingServer::Filesystem {
int PathContext::create(FilesystemAuthority authority, PathContext& output) {
	PathContext candidate;
	int error = authority.root(candidate._root); if (error) return error;
	candidate._authority = std::move(authority);
	candidate._currentDirectory = candidate._root;
	output = std::move(candidate); return 0;
}

int PathContext::startupStatus() const {
	// Each status call takes just its own volume lock. Do not cache the
	// result across child readiness or subsequent process attachments.
	auto check = [](FilesystemAuthority authority, const RecordedReference& root) {
		RecordedStatus status;
		if (int error = authority.status(root, status)) return error;
		return status.metadata.kind == Records::Kind::Directory ? 0 : -ESTALE;
	};
	if (int error = check(_authority, _root)) return error;
	for (auto mount = _mounts.get(); mount; mount = mount->next.get())
		if (int error = check(mount->authority, mount->root)) return error;
	return 0;
}

const PathContext::Mount* PathContext::mountedAt(const RecordedReference& directory) const noexcept {
	for (auto m = _mounts.get(); m; m = m->next.get())
		if (m->covered.sameObject(directory)) return m;
	return nullptr;
}

const PathContext::Mount* PathContext::mountedRoot(const RecordedReference& directory) const noexcept {
	for (auto m = _mounts.get(); m; m = m->next.get())
		if (m->root.sameObject(directory)) return m;
	return nullptr;
}

FilesystemAuthority PathContext::authorityFor(const RecordedReference& object) const noexcept {
	if (_authority.owns(object)) return _authority;
	for (auto m = _mounts.get(); m; m = m->next.get())
		if (m->authority.owns(object)) return m->authority;
	return {};
}

int PathContext::withWritableMount(const RecordedReference& covered, FilesystemAuthority writable,
	PathContext& output) const {
	RecordedReference root;
	if (int error = writable.root(root)) return error;
	auto base = _authority;
	if (int error = base.validateMountPoint(covered, writable)) return error;
	RecordedStatus status;
	if (int error = writable.status(root, status)) return error;
	for (auto m = _mounts.get(); m; m = m->next.get())
		if (m->covered.sameObject(covered) || m->volume == status.key.volume) return -EBUSY;
	try {
		PathContext candidate = *this;
		candidate._mounts = std::make_shared<Mount>(Mount{covered, root, writable, status.key.volume, _mounts});
		output = std::move(candidate);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int PathContext::withCurrentDirectory(const RecordedReference& directory,
	const OperationCredentials& credentials, PathContext& output) const {
	auto authority = authorityFor(directory);
	int error = authority.searchRetainedDirectory(directory, credentials, CredentialBasis::Effective);
	if (error) return error;
	PathContext candidate = *this;
	candidate._currentDirectory = directory;
	output = std::move(candidate); return 0;
}
}
