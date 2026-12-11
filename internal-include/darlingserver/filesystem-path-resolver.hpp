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
// Controlled traversal keeps stops typed for its Process owner and only reads
// the retained native-work token while an authority operation holds its lock.
class PathResolver {
	PathContext _context;
	int resolveWith(FilesystemAuthority& authority, const std::string& path,
		const OperationCredentials& credentials, const ResolveOptions& options,
		PathSelection& output, const RecordedReference* dirfd, size_t reservedSuffix = 0) const;
	NativeWorkOutcome resolveWith(const NativeWorkContext& work, FilesystemAuthority& authority,
		const std::string& path, const OperationCredentials& credentials, const ResolveOptions& options,
		PathSelection& output, const RecordedReference* dirfd, size_t reservedSuffix = 0) const;
	int namespaceLeaf(const std::string& path, const OperationCredentials& credentials,
		bool allowMissing, PathSelection& output, const RecordedReference* dirfd) const;
public:
	// Development bounds, not a declaration of guest PATH_MAX/SYMLOOP_MAX.
	static constexpr size_t maxPathBytes = 4096;
	static constexpr size_t maxComponentBytes = 255;
	static constexpr unsigned maxSymbolicLinks = 40;
	explicit PathResolver(PathContext context): _context(std::move(context)) {}
	int resolve(const std::string& path, const OperationCredentials& credentials,
		const ResolveOptions& options, PathSelection& output,
		const RecordedReference* dirfd = nullptr) const;
	NativeWorkOutcome resolve(const NativeWorkContext& work, const std::string& path,
		const OperationCredentials& credentials, const ResolveOptions& options,
		PathSelection& output, const RecordedReference* dirfd = nullptr) const;
	int status(const std::string& path, const OperationCredentials& credentials,
		PathFinalSymlink finalSymlink, RecordedStatus& output, const RecordedReference* dirfd = nullptr) const;
	NativeWorkOutcome status(const NativeWorkContext& work, const std::string& path,
		const OperationCredentials& credentials, PathFinalSymlink finalSymlink,
		RecordedStatus& output, const RecordedReference* dirfd = nullptr) const;
	int readlink(const std::string& path, const OperationCredentials& credentials,
		std::string& output, const RecordedReference* dirfd = nullptr) const;
	NativeWorkOutcome readlink(const NativeWorkContext& work, const std::string& path,
		const OperationCredentials& credentials, std::string& output,
		const RecordedReference* dirfd = nullptr) const;
	int access(const std::string& path, const OperationCredentials& credentials,
		int mask, const RecordedReference* dirfd = nullptr,
		CredentialBasis basis = CredentialBasis::Real, PathFinalSymlink finalSymlink = PathFinalSymlink::Follow) const;
	NativeWorkOutcome access(const NativeWorkContext& work, const std::string& path,
		const OperationCredentials& credentials, int mask, const RecordedReference* dirfd = nullptr,
		CredentialBasis basis = CredentialBasis::Real, PathFinalSymlink finalSymlink = PathFinalSymlink::Follow) const;
	// Regular data opening only. Retain selects the literal link but cannot
	// grant data access to it. Reject models a final no-follow refusal.
	int open(const std::string& path, const OperationCredentials& credentials,
		DataAccess access, PathFinalSymlink finalSymlink, RecordedReference& output,
		const RecordedReference* dirfd = nullptr) const;
	int openSelected(const PathSelection& selected, const OperationCredentials& credentials,
		DataAccess access, RecordedReference& output) const;
	NativeWorkOutcome open(const NativeWorkContext& work, const std::string& path,
		const OperationCredentials& credentials, DataAccess access, PathFinalSymlink finalSymlink,
		RecordedReference& output, const RecordedReference* dirfd = nullptr) const;
	NativeWorkOutcome openSelected(const NativeWorkContext& work, const PathSelection& selected,
		const OperationCredentials& credentials, DataAccess access, RecordedReference& output) const;
	// Exclusive creation and namespace mutations preserve the literal final
	// name. Prefix symlinks still use the ordinary resolver; a trailing slash
	// never turns a final namespace symlink into its target for these consumers.
	int create(const std::string& path, const OperationCredentials& credentials,
		Records::Kind kind, uint16_t mode, const std::string& symlinkTarget,
		DataAccess initialAccess, RecordedReference& output, const RecordedReference* dirfd = nullptr) const;
	int chmod(const std::string& path, const OperationCredentials& credentials, uint16_t mode,
		PathFinalSymlink finalSymlink, const RecordedReference* dirfd = nullptr) const;
	int chown(const std::string& path, const OperationCredentials& credentials,
		std::optional<uint32_t> uid, std::optional<uint32_t> gid, PathFinalSymlink finalSymlink,
		const RecordedReference* dirfd = nullptr) const;
	int truncate(const std::string& path, const OperationCredentials& credentials, uint64_t size,
		PathFinalSymlink finalSymlink, const RecordedReference* dirfd = nullptr) const;
	// The source link policy is explicit, as with linkat's follow flag. The
	// destination is always a literal name and must be absent.
	int link(const std::string& source, const RecordedReference* sourceDirectory,
		const std::string& target, const RecordedReference* targetDirectory,
		const OperationCredentials& credentials, PathFinalSymlink sourceSymlink) const;
	int rename(const std::string& source, const RecordedReference* sourceDirectory,
		const std::string& target, const RecordedReference* targetDirectory,
		const OperationCredentials& credentials) const;
	int remove(const std::string& path, const OperationCredentials& credentials, bool removeDirectory,
		const RecordedReference* dirfd = nullptr) const;
};
}
#endif
