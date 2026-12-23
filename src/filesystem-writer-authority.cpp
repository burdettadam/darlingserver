// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/filesystem-writer-channel.hpp>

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
}
