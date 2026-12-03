#ifndef _DARLINGSERVER_FILESYSTEM_PATH_CONTEXT_HPP_
#define _DARLINGSERVER_FILESYSTEM_PATH_CONTEXT_HPP_

#include <darlingserver/filesystem-authority.hpp>

namespace DarlingServer::Filesystem {
class PathResolver;

// A copyable internal snapshot. Root is this authority's managed root; cwd is
// a retained directory, never a diagnostic pathname or a native descriptor.
// No process adapter, chroot mutation, mount routing or activation is provided.
class PathContext {
	FilesystemAuthority _authority;
	RecordedReference _root, _currentDirectory;
	friend class PathResolver;
	friend class ProcessState;
public:
	PathContext() = default;
	static int create(FilesystemAuthority authority, PathContext& output);
	int withCurrentDirectory(const RecordedReference& directory,
		const OperationCredentials& credentials, PathContext& output) const;
	const RecordedReference& root() const noexcept { return _root; }
	const RecordedReference& currentDirectory() const noexcept { return _currentDirectory; }
};
}
#endif
