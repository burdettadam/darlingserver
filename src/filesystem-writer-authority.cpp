// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/filesystem-writer-channel.hpp>
#include <darlingserver/startup-writable-roots.hpp>
#include <new>

namespace DarlingServer::Filesystem {
int FilesystemAuthority::seedProtectedWritable(int root, int stage,
	std::unique_ptr<Records::WriterChannel> writer, const ComponentVolume& volume,
	const std::vector<ExplicitSeed>& seeds, const WritableObjectPins& pins,
	FilesystemAuthority& output) {
	return seedProtectedBackend(root, stage, std::move(writer), volume, seeds, pins, output);
}
int FilesystemAuthority::resumeProtectedWritable(int root, int stage,
	std::unique_ptr<Records::WriterChannel> writer, const ComponentVolume& volume,
	const WritableObjectPins& pins, FilesystemAuthority& output) {
	return resumeProtectedBackend(root, stage, std::move(writer), volume, pins, output);
}
int FilesystemAuthority::joinStartupWritable(std::shared_ptr<const StartupWritableRoots> roots,
	std::unique_ptr<Records::WriterChannel> writer, const ComponentVolume& volume,
	const std::vector<ExplicitSeed>* seed, const WritableObjectPins& pins, FilesystemAuthority& output) {
	if (!roots || !writer) return -EINVAL;
	const int data=roots->_data.descriptor(), stage=roots->_stage.descriptor();
	try {
		auto check = [roots](int d, int s) { return roots->status(d,s); };
		return joinStartupBackend(data, stage, std::move(writer), volume, seed, pins, std::move(check), output);
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

}
