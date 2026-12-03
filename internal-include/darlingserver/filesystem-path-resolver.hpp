#ifndef _DARLINGSERVER_FILESYSTEM_PATH_RESOLVER_HPP_
#define _DARLINGSERVER_FILESYSTEM_PATH_RESOLVER_HPP_

#include <darlingserver/filesystem-path-context.hpp>

namespace DarlingServer::Filesystem {
enum class PathFinalSymlink { Follow, Retain, Reject };
enum class MissingFinal { Reject, Allow, AllowDirectory };
struct ResolveOptions {
	PathFinalSymlink finalSymlink = PathFinalSymlink::Follow;
	MissingFinal missingFinal = MissingFinal::Reject;
	CredentialBasis credentialBasis = CredentialBasis::Effective;
};
struct PathSelection {
	RecordedReference parent;
	std::string name;
	RecordedReference object; // Empty only for a permitted missing final name.
	bool requiresDirectory = false;
	bool hasNamedLeaf() const noexcept { return bool(parent) && !name.empty(); }
};

// General internal pathname selection plus bounded consumers. Every operation
// supplies current explicit credentials; no context caches a permission grant.
// A null dirfd selects cwd. An absolute path ignores even an invalid dirfd.
// Outputs are replaced only on success. Errors are negative native errno values.
class PathResolver {
	PathContext _context;
	int resolveWith(FilesystemAuthority& authority, const std::string& path,
		const OperationCredentials& credentials, const ResolveOptions& options,
		PathSelection& output, const RecordedReference* dirfd) const;
public:
	// Development bounds, not a declaration of guest PATH_MAX/SYMLOOP_MAX.
	static constexpr size_t maxPathBytes = 4096;
	static constexpr size_t maxComponentBytes = 255;
	static constexpr unsigned maxSymbolicLinks = 40;
	explicit PathResolver(PathContext context): _context(std::move(context)) {}
	int resolve(const std::string& path, const OperationCredentials& credentials,
		const ResolveOptions& options, PathSelection& output,
		const RecordedReference* dirfd = nullptr) const;
	int status(const std::string& path, const OperationCredentials& credentials,
		PathFinalSymlink finalSymlink, RecordedStatus& output, const RecordedReference* dirfd = nullptr) const;
	int readlink(const std::string& path, const OperationCredentials& credentials,
		std::string& output, const RecordedReference* dirfd = nullptr) const;
	int access(const std::string& path, const OperationCredentials& credentials,
		int mask, const RecordedReference* dirfd = nullptr) const;
	// Regular data opening only. Retain selects the literal link but cannot
	// grant data access to it. Reject models a final no-follow refusal.
	int open(const std::string& path, const OperationCredentials& credentials,
		DataAccess access, PathFinalSymlink finalSymlink, RecordedReference& output,
		const RecordedReference* dirfd = nullptr) const;
	int openSelected(const PathSelection& selected, const OperationCredentials& credentials,
		DataAccess access, RecordedReference& output) const;
};
}
#endif
