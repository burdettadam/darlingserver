#include <darlingserver/filesystem-path-resolver.hpp>

#include <cerrno>
#include <new>
#include <unistd.h>

namespace DarlingServer::Filesystem {
namespace {
bool validOptions(const ResolveOptions& options) {
	return (options.finalSymlink == PathFinalSymlink::Follow || options.finalSymlink == PathFinalSymlink::Retain ||
		options.finalSymlink == PathFinalSymlink::Reject) &&
		(options.missingFinal == MissingFinal::Reject || options.missingFinal == MissingFinal::Allow ||
		options.missingFinal == MissingFinal::AllowDirectory) &&
		(options.credentialBasis == CredentialBasis::Effective || options.credentialBasis == CredentialBasis::Real);
}
int validPath(const std::string& path) {
	if (path.empty()) return -ENOENT;
	if (path.size() > PathResolver::maxPathBytes) return -ENAMETOOLONG;
	return path.find('\0') == std::string::npos ? 0 : -EINVAL;
}
int substituteSymlink(const std::string& target, const std::string& remaining, size_t suffix,
	std::string& output, size_t reservedSuffix = 0) {
	int error = validPath(target); if (error) return error;
	if (suffix > remaining.size()) return -EINVAL;
	size_t suffixBytes = remaining.size() - suffix;
	if (reservedSuffix > PathResolver::maxPathBytes || suffixBytes > PathResolver::maxPathBytes - reservedSuffix ||
		target.size() > PathResolver::maxPathBytes - reservedSuffix - suffixBytes)
		return -ENAMETOOLONG;
	std::string candidate = target + remaining.substr(suffix);
	output = std::move(candidate); return 0;
}
}

int PathResolver::resolveWith(FilesystemAuthority& authority, const std::string& path,
	const OperationCredentials& credentials, const ResolveOptions& options, PathSelection& output,
	const RecordedReference* dirfd, size_t reservedSuffix) const {
	return resolveWith(NativeWorkContext(), authority, path, credentials, options, output, dirfd, reservedSuffix).error;
}

NativeWorkOutcome PathResolver::resolveWith(const NativeWorkContext& work, FilesystemAuthority& authority,
	const std::string& path, const OperationCredentials& credentials, const ResolveOptions& options,
	PathSelection& output, const RecordedReference* dirfd, size_t reservedSuffix) const {
	if (!validOptions(options)) return {-EINVAL};
	int error = validPath(path); if (error) return {error};
	auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	// Validate the explicit credentials and live authority without asking for
	// root search permission: resolving '/' alone has no searched prefix.
	outcome = authority.accessRetained(work, _context._root, credentials, F_OK);
	if (!outcome.succeeded()) return outcome;
	RecordedReference current = path.front() == '/' ? _context._root :
		dirfd ? *dirfd : _context._currentDirectory;
	authority = _context.authorityFor(current);
	std::string remaining = path;
	size_t offset = 0;
	unsigned links = 0;
	for (;;) {
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		size_t begin = remaining.find_first_not_of('/', offset);
		if (begin == std::string::npos) {
			RecordedStatus state;
			outcome = authority.status(work, current, state); if (!outcome.succeeded()) return outcome;
			if (state.metadata.kind != Records::Kind::Directory) return {-ENOTDIR};
			PathSelection candidate; candidate.object = current; candidate.requiresDirectory = true;
			outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
			output = std::move(candidate); return {};
		}
		size_t end = remaining.find('/', begin);
		if (end == std::string::npos) end = remaining.size();
		if (end - begin > maxComponentBytes) return {-ENAMETOOLONG};
		bool last = remaining.find_first_not_of('/', end) == std::string::npos;
		bool trailing = last && end < remaining.size();
		std::string name = remaining.substr(begin, end - begin);
		PathSelection candidate;
		if (name == ".") {
			outcome = authority.searchRetainedDirectory(work, current, credentials, options.credentialBasis);
			if (!outcome.succeeded()) return outcome;
			candidate.object = current;
		} else if (name == "..") {
			if (const auto* mount = _context.mountedRoot(current)) {
				outcome = authority.searchRetainedDirectory(work, current, credentials, options.credentialBasis);
				if (!outcome.succeeded()) return outcome;
				current = mount->covered;
				authority = _context._authority;
			}
			outcome = authority.parentRetainedDirectory(work, current, credentials, options.credentialBasis, candidate.object);
			if (!outcome.succeeded()) return outcome;
		} else {
			candidate.parent = current; candidate.name = std::move(name);
			outcome = authority.lookupRetained(work, current, candidate.name, credentials, options.credentialBasis, candidate.object);
			if (!outcome.succeeded()) {
				if (outcome.stop != NativeWorkStop::None || outcome.error != -ENOENT || !last ||
					options.missingFinal == MissingFinal::Reject ||
					(trailing && options.missingFinal != MissingFinal::AllowDirectory)) return outcome;
				candidate.requiresDirectory = trailing;
				// This is a selected name only. Creation still needs the authority's
				// parent write/search, read-only, kind and atomic existence checks.
				outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
				output = std::move(candidate); return {};
			}
			if (const auto* mount = _context.mountedAt(candidate.object)) {
				// Crossing consumes the name on the base. The mounted root
				// has no mutable leaf in the containing directory.
				candidate = {};
				candidate.object = mount->root;
				authority = mount->authority;
			}
		}
		RecordedStatus state;
		outcome = authority.status(work, candidate.object, state); if (!outcome.succeeded()) return outcome;
		if (state.metadata.kind == Records::Kind::Symlink) {
			if (last && !trailing && options.finalSymlink == PathFinalSymlink::Reject) return {-ELOOP};
			if (!last || trailing || options.finalSymlink == PathFinalSymlink::Follow) {
				if (links == maxSymbolicLinks) return {-ELOOP};
				++links;
				std::string target;
				outcome = authority.readlink(work, candidate.object, target); if (!outcome.succeeded()) return outcome;
				// POSIX permits ENOENT for an empty link target. This component
				// chooses that conservative result rather than inventing a name.
				outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
				std::string next;
				error = substituteSymlink(target, remaining, end, next, reservedSuffix); if (error) return {error};
				if (target.front() == '/') {
					current = _context._root;
					authority = _context._authority;
				}
				// Otherwise current is still the retained containing directory.
				remaining = std::move(next); offset = 0; continue;
			}
		}
		if (last) {
			if (trailing && state.metadata.kind != Records::Kind::Directory) return {-ENOTDIR};
			candidate.requiresDirectory = trailing;
			outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
			output = std::move(candidate); return {};
		}
		if (state.metadata.kind != Records::Kind::Directory) return {-ENOTDIR};
		current = std::move(candidate.object); offset = end;
	}
}

int PathResolver::resolve(const std::string& path, const OperationCredentials& credentials,
	const ResolveOptions& options, PathSelection& output, const RecordedReference* dirfd) const {
	return resolve(NativeWorkContext(), path, credentials, options, output, dirfd).error;
}

NativeWorkOutcome PathResolver::resolve(const NativeWorkContext& work, const std::string& path,
	const OperationCredentials& credentials, const ResolveOptions& options,
	PathSelection& output, const RecordedReference* dirfd) const {
	try {
		auto authority = _context._authority;
		return resolveWith(work, authority, path, credentials, options, output, dirfd);
	} catch (const std::bad_alloc&) { return {-ENOMEM}; }
}

int PathResolver::status(const std::string& path, const OperationCredentials& credentials,
	PathFinalSymlink finalSymlink, RecordedStatus& output, const RecordedReference* dirfd) const {
	return status(NativeWorkContext(), path, credentials, finalSymlink, output, dirfd).error;
}

NativeWorkOutcome PathResolver::status(const NativeWorkContext& work, const std::string& path,
	const OperationCredentials& credentials, PathFinalSymlink finalSymlink,
	RecordedStatus& output, const RecordedReference* dirfd) const {
	PathSelection selected;
	auto outcome = resolve(work, path, credentials, {finalSymlink, MissingFinal::Reject, CredentialBasis::Effective}, selected, dirfd);
	if (!outcome.succeeded()) return outcome;
	auto authority = _context.authorityFor(selected.object);
	RecordedStatus candidate;
	outcome = authority.status(work, selected.object, candidate); if (!outcome.succeeded()) return outcome;
	outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	output = std::move(candidate); return {};
}

int PathResolver::readlink(const std::string& path, const OperationCredentials& credentials,
	std::string& output, const RecordedReference* dirfd) const {
	return readlink(NativeWorkContext(), path, credentials, output, dirfd).error;
}

NativeWorkOutcome PathResolver::readlink(const NativeWorkContext& work, const std::string& path,
	const OperationCredentials& credentials, std::string& output, const RecordedReference* dirfd) const {
	PathSelection selected;
	auto outcome = resolve(work, path, credentials, {PathFinalSymlink::Retain, MissingFinal::Reject, CredentialBasis::Effective}, selected, dirfd);
	if (!outcome.succeeded()) return outcome;
	auto authority = _context.authorityFor(selected.object);
	std::string candidate;
	outcome = authority.readlink(work, selected.object, candidate); if (!outcome.succeeded()) return outcome;
	outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	output = std::move(candidate); return {};
}

int PathResolver::access(const std::string& path, const OperationCredentials& credentials,
	int mask, const RecordedReference* dirfd, CredentialBasis basis, PathFinalSymlink finalSymlink) const {
	return access(NativeWorkContext(), path, credentials, mask, dirfd, basis, finalSymlink).error;
}

NativeWorkOutcome PathResolver::access(const NativeWorkContext& work, const std::string& path,
	const OperationCredentials& credentials, int mask, const RecordedReference* dirfd,
	CredentialBasis basis, PathFinalSymlink finalSymlink) const {
	if ((mask & ~7) || (finalSymlink != PathFinalSymlink::Follow && finalSymlink != PathFinalSymlink::Retain))
		return {-EINVAL};
	PathSelection selected;
	auto outcome = resolve(work, path, credentials, {finalSymlink, MissingFinal::Reject, basis}, selected, dirfd);
	if (!outcome.succeeded()) return outcome;
	auto authority = _context.authorityFor(selected.object);
	outcome = authority.accessRetained(work, selected.object, credentials, mask, basis, finalSymlink == PathFinalSymlink::Retain);
	return outcome.succeeded() ? work.checkpoint() : outcome;
}

int PathResolver::open(const std::string& path, const OperationCredentials& credentials,
	DataAccess accessValue, PathFinalSymlink finalSymlink, RecordedReference& output, const RecordedReference* dirfd) const {
	return open(NativeWorkContext(), path, credentials, accessValue, finalSymlink, output, dirfd).error;
}

NativeWorkOutcome PathResolver::open(const NativeWorkContext& work, const std::string& path,
	const OperationCredentials& credentials, DataAccess accessValue, PathFinalSymlink finalSymlink,
	RecordedReference& output, const RecordedReference* dirfd) const {
	if (accessValue != DataAccess::Read && accessValue != DataAccess::Write && accessValue != DataAccess::ReadWrite) return {-EINVAL};
	PathSelection selected;
	auto outcome = resolve(work, path, credentials, {finalSymlink, MissingFinal::Reject, CredentialBasis::Effective}, selected, dirfd);
	return outcome.succeeded() ? openSelected(work, selected, credentials, accessValue, output) : outcome;
}

int PathResolver::openSelected(const PathSelection& selected, const OperationCredentials& credentials,
	DataAccess accessValue, RecordedReference& output) const {
	return openSelected(NativeWorkContext(), selected, credentials, accessValue, output).error;
}

NativeWorkOutcome PathResolver::openSelected(const NativeWorkContext& work, const PathSelection& selected,
	const OperationCredentials& credentials, DataAccess accessValue, RecordedReference& output) const {
	if (accessValue != DataAccess::Read && accessValue != DataAccess::Write && accessValue != DataAccess::ReadWrite) return {-EINVAL};
	if (!selected.object) return {-ENOENT};
	auto authority = _context.authorityFor(selected.object);
	RecordedStatus state;
	auto outcome = authority.status(work, selected.object, state); if (!outcome.succeeded()) return outcome;
	if (selected.requiresDirectory && state.metadata.kind != Records::Kind::Directory) return {-ENOTDIR};
	if (!selected.hasNamedLeaf()) return {state.metadata.kind == Records::Kind::Directory ? -EISDIR : -EINVAL};
	RecordedReference candidate;
	outcome = authority.openRetained(work, selected.parent, selected.name, selected.object, credentials, accessValue, candidate);
	if (!outcome.succeeded()) return outcome;
	outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	output = std::move(candidate); return {};
}

int PathResolver::namespaceLeaf(const std::string& path, const OperationCredentials& credentials,
	bool allowMissing, PathSelection& output, const RecordedReference* dirfd) const {
	try {
		int error = validPath(path); if (error) return error;
		size_t last = path.find_last_not_of('/');
		if (last == std::string::npos) return resolve(path, credentials, {}, output, dirfd);
		size_t separator = path.rfind('/', last);
		size_t begin = separator == std::string::npos ? 0 : separator + 1;
		if (last - begin + 1 > maxComponentBytes) return -ENAMETOOLONG;
		std::string name = path.substr(begin, last - begin + 1);
		if (name == "." || name == "..") return resolve(path, credentials, {}, output, dirfd);
		// Resolve only the prefix using the common traversal implementation.
		// Its retained object remains the parent if it is renamed in the meantime.
		std::string prefix = begin ? path.substr(0, begin) : ".";
		PathSelection parent;
		auto authority = _context._authority;
		// Prefix expansion still consumes the original complete pathname budget,
		// including the literal leaf and any trailing slash bytes removed here.
		error = resolveWith(authority, prefix, credentials, {}, parent, dirfd, path.size() - begin);
		if (error) return error;
		PathSelection candidate;
		candidate.parent = std::move(parent.object);
		candidate.name = std::move(name);
		candidate.requiresDirectory = last + 1 < path.size();
		error = authority.lookupRetained(candidate.parent, candidate.name, credentials,
			CredentialBasis::Effective, candidate.object);
		if (error && (error != -ENOENT || !allowMissing)) return error;
		if (!error && _context.mountedAt(candidate.object)) return -EBUSY;
		output = std::move(candidate); return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int PathResolver::create(const std::string& path, const OperationCredentials& credentials,
	Records::Kind kind, uint16_t mode, const std::string& symlinkTarget, DataAccess initialAccess,
	RecordedReference& output, const RecordedReference* dirfd) const {
	PathSelection selected;
	int error = namespaceLeaf(path, credentials, true, selected, dirfd); if (error) return error;
	if (selected.object) return -EEXIST;
	if (!selected.hasNamedLeaf()) return -EINVAL;
	if (selected.requiresDirectory && kind != Records::Kind::Directory) return -ENOENT;
	auto authority = _context.authorityFor(selected.parent);
	return authority.createRetained(selected.parent, selected.name, credentials, kind, mode,
		symlinkTarget, initialAccess, output);
}

int PathResolver::chmod(const std::string& path, const OperationCredentials& credentials, uint16_t mode,
	PathFinalSymlink finalSymlink, const RecordedReference* dirfd) const {
	PathSelection selected;
	int error = resolve(path, credentials, {finalSymlink, MissingFinal::Reject, CredentialBasis::Effective}, selected, dirfd);
	if (error) return error;
	auto authority = _context.authorityFor(selected.object);
	return authority.chmod(selected.object, credentials, mode);
}

int PathResolver::chown(const std::string& path, const OperationCredentials& credentials,
	std::optional<uint32_t> uid, std::optional<uint32_t> gid, PathFinalSymlink finalSymlink,
	const RecordedReference* dirfd) const {
	PathSelection selected;
	int error = resolve(path, credentials, {finalSymlink, MissingFinal::Reject, CredentialBasis::Effective}, selected, dirfd);
	if (error) return error;
	auto authority = _context.authorityFor(selected.object);
	return authority.chown(selected.object, credentials, uid, gid);
}

int PathResolver::truncate(const std::string& path, const OperationCredentials& credentials, uint64_t size,
	PathFinalSymlink finalSymlink, const RecordedReference* dirfd) const {
	RecordedReference data;
	int error = open(path, credentials, DataAccess::Write, finalSymlink, data, dirfd); if (error) return error;
	auto authority = _context.authorityFor(data);
	return authority.truncate(data, credentials, size);
}

int PathResolver::link(const std::string& source, const RecordedReference* sourceDirectory,
	const std::string& target, const RecordedReference* targetDirectory,
	const OperationCredentials& credentials, PathFinalSymlink sourceSymlink) const {
	PathSelection from, to;
	int error = resolve(source, credentials, {sourceSymlink, MissingFinal::Reject, CredentialBasis::Effective}, from, sourceDirectory);
	if (error) return error;
	auto authority = _context.authorityFor(from.object);
	RecordedStatus state;
	error = authority.status(from.object, state); if (error) return error;
	if (state.metadata.kind == Records::Kind::Directory) return -EPERM;
	if (!from.hasNamedLeaf()) return -EINVAL;
	error = namespaceLeaf(target, credentials, true, to, targetDirectory); if (error) return error;
	if (to.object) return -EEXIST;
	if (!to.hasNamedLeaf()) return -EINVAL;
	if (to.requiresDirectory) return -ENOTDIR;
	if (!authority.owns(to.parent)) return -EXDEV;
	return authority.linkRetained(from.parent, from.name, from.object, to.parent, to.name, credentials);
}

int PathResolver::rename(const std::string& source, const RecordedReference* sourceDirectory,
	const std::string& target, const RecordedReference* targetDirectory,
	const OperationCredentials& credentials) const {
	PathSelection from, to;
	int error = namespaceLeaf(source, credentials, false, from, sourceDirectory); if (error) return error;
	error = namespaceLeaf(target, credentials, true, to, targetDirectory); if (error) return error;
	if (!from.hasNamedLeaf() || !to.hasNamedLeaf()) return -EINVAL;
	auto authority = _context.authorityFor(from.parent);
	if (!authority.owns(to.parent)) return -EXDEV;
	for (const auto* selected : {&from, &to}) {
		if (!selected->requiresDirectory) continue;
		if (!selected->object) return -ENOENT;
		RecordedStatus state;
		error = authority.status(selected->object, state); if (error) return error;
		if (state.metadata.kind != Records::Kind::Directory) return -ENOTDIR;
	}
	return authority.renameRetained(from.parent, from.name, from.object, to.parent, to.name, to.object, credentials);
}

int PathResolver::remove(const std::string& path, const OperationCredentials& credentials, bool removeDirectory,
	const RecordedReference* dirfd) const {
	PathSelection selected;
	int error = namespaceLeaf(path, credentials, false, selected, dirfd); if (error) return error;
	if (!selected.hasNamedLeaf()) return path.find_first_not_of('/') == std::string::npos ? -EBUSY : -EINVAL;
	auto authority = _context.authorityFor(selected.object);
	if (selected.requiresDirectory) {
		RecordedStatus state;
		error = authority.status(selected.object, state); if (error) return error;
		if (state.metadata.kind != Records::Kind::Directory) return -ENOTDIR;
	}
	return authority.removeRetained(selected.parent, selected.name, selected.object, credentials, removeDirectory);
}
}
