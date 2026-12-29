// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/filesystem-writer-channel.hpp>
#include <darlingserver/startup-writable-session.hpp>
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

int StartupWritableSession::prepare(const char* privateParent, const char* storeParent, const std::string& store,
			uid_t writerUid, gid_t writerGid, uid_t serverUid, gid_t serverGid, Plan plan) {
	if (pending()) return -EBUSY;
	if (plan.volume.readOnly || !plan.volume.writableReporting || plan.inventory.valueless_by_exception())
		return -EINVAL;
	const auto count = std::visit([](const auto& entries) { return entries.size(); }, plan.inventory);
	if (!count || count > Records::maxEdges + 1) return -EINVAL;
	std::shared_ptr<const StartupWritableRoots> roots;
	if (int error = StartupWritableRoots::capture(privateParent, serverUid, serverGid, roots))
		return error;
	if (int error = Records::StartupRecordWriter::launch(storeParent, store,
			writerUid, writerGid, serverUid, serverGid, std::holds_alternative<Seed>(plan.inventory), _writer))
		return error;
	_roots = std::move(roots);
	_plan.emplace(std::move(plan));
	return 0;
}

int FilesystemAuthority::joinStartupWritable(StartupWritableSession&& session) {
	if (!session.pending()) return -ENOENT;
	auto roots = std::move(session._roots);
	auto plan = std::move(*session._plan);
	session._plan.reset();
	std::unique_ptr<Records::WriterChannel> writer;
	if (int error = session._writer.take(writer)) return error;
	try {
		const auto* seed = std::get_if<StartupWritableSession::Seed>(&plan.inventory);
		StartupWritableSession::Resume names;
		if (seed) {
			names.reserve(seed->size());
			for (const auto& entry : *seed) names.push_back(entry.path);
		} else {
			names = std::move(std::get<StartupWritableSession::Resume>(plan.inventory));
		}
		WritableObjectPins pins;
		if (int error = roots->pin(names, pins)) return error;
		auto check = [roots](int data, int stage) { return roots->status(data, stage); };
		return joinStartupBackend(roots->_data.descriptor(), roots->_stage.descriptor(),
			std::move(writer), plan.volume, seed, pins, std::move(check), *this);
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}
}
