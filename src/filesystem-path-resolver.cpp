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
	std::string& output) {
	int error = validPath(target); if (error) return error;
	if (suffix > remaining.size()) return -EINVAL;
	size_t suffixBytes = remaining.size() - suffix;
	if (suffixBytes > PathResolver::maxPathBytes || target.size() > PathResolver::maxPathBytes - suffixBytes)
		return -ENAMETOOLONG;
	std::string candidate = target + remaining.substr(suffix);
	output = std::move(candidate); return 0;
}
}

int PathResolver::resolveWith(FilesystemAuthority& authority, const std::string& path,
	const OperationCredentials& credentials, const ResolveOptions& options, PathSelection& output,
	const RecordedReference* dirfd) const {
	if (!validOptions(options)) return -EINVAL;
	int error = validPath(path); if (error) return error;
	// Validate the explicit credentials and live authority without asking for
	// root search permission: resolving '/' alone has no searched prefix.
	error = authority.accessRetained(_context._root, credentials, F_OK); if (error) return error;
	RecordedReference current = path.front() == '/' ? _context._root :
		dirfd ? *dirfd : _context._currentDirectory;
	std::string remaining = path;
	size_t offset = 0;
	unsigned links = 0;
	for (;;) {
		size_t begin = remaining.find_first_not_of('/', offset);
		if (begin == std::string::npos) {
			RecordedStatus state;
			error = authority.status(current, state); if (error) return error;
			if (state.metadata.kind != Records::Kind::Directory) return -ENOTDIR;
			PathSelection candidate; candidate.object = current; candidate.requiresDirectory = true;
			output = std::move(candidate); return 0;
		}
		size_t end = remaining.find('/', begin);
		if (end == std::string::npos) end = remaining.size();
		if (end - begin > maxComponentBytes) return -ENAMETOOLONG;
		bool last = remaining.find_first_not_of('/', end) == std::string::npos;
		bool trailing = last && end < remaining.size();
		std::string name = remaining.substr(begin, end - begin);
		PathSelection candidate;
		if (name == ".") {
			error = authority.searchRetainedDirectory(current, credentials, options.credentialBasis);
			if (error) return error;
			candidate.object = current;
		} else if (name == "..") {
			error = authority.parentRetainedDirectory(current, credentials, options.credentialBasis, candidate.object);
			if (error) return error;
		} else {
			candidate.parent = current; candidate.name = std::move(name);
			error = authority.lookupRetained(current, candidate.name, credentials, options.credentialBasis, candidate.object);
			if (error) {
				if (error != -ENOENT || !last || options.missingFinal == MissingFinal::Reject ||
					(trailing && options.missingFinal != MissingFinal::AllowDirectory)) return error;
				candidate.requiresDirectory = trailing;
				// This is a selected name only. Creation still needs the authority's
				// parent write/search, read-only, kind and atomic existence checks.
				output = std::move(candidate); return 0;
			}
		}
		RecordedStatus state;
		error = authority.status(candidate.object, state); if (error) return error;
		if (state.metadata.kind == Records::Kind::Symlink) {
			if (last && !trailing && options.finalSymlink == PathFinalSymlink::Reject) return -ELOOP;
			if (!last || trailing || options.finalSymlink == PathFinalSymlink::Follow) {
				if (links == maxSymbolicLinks) return -ELOOP;
				++links;
				std::string target;
				error = authority.readlink(candidate.object, target); if (error) return error;
				// POSIX permits ENOENT for an empty link target. This component
				// chooses that conservative result rather than inventing a name.
				std::string next;
				error = substituteSymlink(target, remaining, end, next); if (error) return error;
				if (target.front() == '/') current = _context._root;
				// Otherwise current is still the retained containing directory.
				remaining = std::move(next); offset = 0; continue;
			}
		}
		if (last) {
			if (trailing && state.metadata.kind != Records::Kind::Directory) return -ENOTDIR;
			candidate.requiresDirectory = trailing;
			output = std::move(candidate); return 0;
		}
		if (state.metadata.kind != Records::Kind::Directory) return -ENOTDIR;
		current = std::move(candidate.object); offset = end;
	}
}

int PathResolver::resolve(const std::string& path, const OperationCredentials& credentials,
	const ResolveOptions& options, PathSelection& output, const RecordedReference* dirfd) const {
	try {
		auto authority = _context._authority;
		return resolveWith(authority, path, credentials, options, output, dirfd);
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int PathResolver::status(const std::string& path, const OperationCredentials& credentials,
	PathFinalSymlink finalSymlink, RecordedStatus& output, const RecordedReference* dirfd) const {
	PathSelection selected;
	int error = resolve(path, credentials, {finalSymlink, MissingFinal::Reject, CredentialBasis::Effective}, selected, dirfd);
	if (error) return error;
	auto authority = _context._authority;
	return authority.status(selected.object, output);
}

int PathResolver::readlink(const std::string& path, const OperationCredentials& credentials,
	std::string& output, const RecordedReference* dirfd) const {
	PathSelection selected;
	int error = resolve(path, credentials, {PathFinalSymlink::Retain, MissingFinal::Reject, CredentialBasis::Effective}, selected, dirfd);
	if (error) return error;
	auto authority = _context._authority;
	return authority.readlink(selected.object, output);
}

int PathResolver::access(const std::string& path, const OperationCredentials& credentials,
	int mask, const RecordedReference* dirfd) const {
	if (mask & ~7) return -EINVAL;
	PathSelection selected;
	int error = resolve(path, credentials, {PathFinalSymlink::Follow, MissingFinal::Reject, CredentialBasis::Real}, selected, dirfd);
	if (error) return error;
	auto authority = _context._authority;
	return authority.accessRetained(selected.object, credentials, mask);
}

int PathResolver::open(const std::string& path, const OperationCredentials& credentials,
	DataAccess accessValue, PathFinalSymlink finalSymlink, RecordedReference& output, const RecordedReference* dirfd) const {
	if (accessValue != DataAccess::Read && accessValue != DataAccess::Write && accessValue != DataAccess::ReadWrite) return -EINVAL;
	PathSelection selected;
	int error = resolve(path, credentials, {finalSymlink, MissingFinal::Reject, CredentialBasis::Effective}, selected, dirfd);
	return error ? error : openSelected(selected, credentials, accessValue, output);
}

int PathResolver::openSelected(const PathSelection& selected, const OperationCredentials& credentials,
	DataAccess accessValue, RecordedReference& output) const {
	if (accessValue != DataAccess::Read && accessValue != DataAccess::Write && accessValue != DataAccess::ReadWrite) return -EINVAL;
	if (!selected.object) return -ENOENT;
	auto authority = _context._authority;
	RecordedStatus state;
	int error = authority.status(selected.object, state); if (error) return error;
	if (selected.requiresDirectory && state.metadata.kind != Records::Kind::Directory) return -ENOTDIR;
	if (!selected.hasNamedLeaf()) return state.metadata.kind == Records::Kind::Directory ? -EISDIR : -EINVAL;
	return authority.openRetained(selected.parent, selected.name, selected.object, credentials, accessValue, output);
}
}
