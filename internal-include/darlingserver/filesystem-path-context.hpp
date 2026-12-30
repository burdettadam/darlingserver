#ifndef _DARLINGSERVER_FILESYSTEM_PATH_CONTEXT_HPP_
#define _DARLINGSERVER_FILESYSTEM_PATH_CONTEXT_HPP_

#include <darlingserver/filesystem-authority.hpp>

namespace DarlingServer::Filesystem {
class PathResolver;

// The mount table and cwd retain admitted objects across context copies.
// Only empty directories on the immutable base may be covered.
class PathContext {
	struct Mount {
		RecordedReference covered, root;
		FilesystemAuthority authority;
		Records::VolumeId volume;
		std::shared_ptr<const Mount> next;
	};
	std::shared_ptr<const Mount> _mounts;
	const Mount* mountedAt(const RecordedReference& directory) const noexcept;
	const Mount* mountedRoot(const RecordedReference& directory) const noexcept;
	FilesystemAuthority _authority;
	RecordedReference _root, _currentDirectory;
	friend class PathResolver;
	friend class ProcessState;
public:
	PathContext() = default;
	// Revalidate every retained authority before publishing the startup view.
	int startupStatus() const;
	static int create(FilesystemAuthority authority, PathContext& output);
	// Supplied only by native installation assembly. Both keys must come
	// from the selected inventories, never from a guest pathname or stat.
	struct StartupMount {
		std::vector<std::string> components;
		OperationCredentials search;
		Records::Key covered, dataRoot;
		FilesystemAuthority data;
	};
	// Native startup selects both identity domains before looking up any
	// object. No live stat or requester-supplied key selects either side.
	struct Installation {
		struct Domain {
			Records::VolumeId volume;
			Records::GenerationId generation;
		};
		std::vector<std::string> components;
		OperationCredentials search;
		Domain image, writable;
		FilesystemAuthority data;
	};
	static int createInstalled(FilesystemAuthority image, const Installation& installation, PathContext& output);
	static int createMounted(FilesystemAuthority image, const StartupMount& mount, PathContext& output);
	int withWritableMount(const RecordedReference& covered, FilesystemAuthority writable, PathContext& output) const;
	FilesystemAuthority authorityFor(const RecordedReference& object) const noexcept;
	int withCurrentDirectory(const RecordedReference& directory,
		const OperationCredentials& credentials, PathContext& output) const;
	const RecordedReference& root() const noexcept { return _root; }
	const RecordedReference& currentDirectory() const noexcept { return _currentDirectory; }
};
}
#endif
