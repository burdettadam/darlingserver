#include <darlingserver/filesystem-process-state.hpp>
#include <cerrno>
#include <new>

int DarlingServer::Filesystem::ProcessState::prepare(PathContext context, uint16_t mask,
	size_t handles, size_t threadDirectories, std::shared_ptr<ProcessState>& output) {
	if (handles == 0 || handles > maximumHandles || threadDirectories > maximumThreadDirectories)
		return -EINVAL;
	RecordedStatus root{}, cwd{};
	int error = context._authority.status(context.root(), root);
	if (error) return error;
	error = context.authorityFor(context.currentDirectory()).status(context.currentDirectory(), cwd);
	if (error) return error;
	if (root.metadata.kind != Records::Kind::Directory || cwd.metadata.kind != Records::Kind::Directory)
		return -ENOTDIR;
	try {
		auto candidate = std::make_shared<ProcessState>();
		candidate->authority = context._authority;
		candidate->writableReporting = root.writableReporting.has_value();
		candidate->context = std::move(context);
		candidate->mask = mask & 0777;
		candidate->handleLimit = handles;
		candidate->threadDirectoryLimit = threadDirectories;
		output = std::move(candidate);
		return 0;
	} catch (const std::bad_alloc&) {
		return -ENOMEM;
	}
}
