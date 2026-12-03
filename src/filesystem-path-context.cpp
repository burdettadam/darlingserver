#include <darlingserver/filesystem-path-context.hpp>

namespace DarlingServer::Filesystem {
int PathContext::create(FilesystemAuthority authority, PathContext& output) {
	PathContext candidate;
	int error = authority.root(candidate._root); if (error) return error;
	candidate._authority = std::move(authority);
	candidate._currentDirectory = candidate._root;
	output = std::move(candidate); return 0;
}

int PathContext::withCurrentDirectory(const RecordedReference& directory,
	const OperationCredentials& credentials, PathContext& output) const {
	auto authority = _authority;
	int error = authority.searchRetainedDirectory(directory, credentials, CredentialBasis::Effective);
	if (error) return error;
	PathContext candidate = *this;
	candidate._currentDirectory = directory;
	output = std::move(candidate); return 0;
}
}
