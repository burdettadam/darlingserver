#ifndef DARLINGSERVER_RECORDED_STAT_PROJECTION_HPP
#define DARLINGSERVER_RECORDED_STAT_PROJECTION_HPP

#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/recorded-regular-stat.h>
#include <cerrno>

namespace DarlingServer::Filesystem {

namespace detail {
inline int projectKind(const RecordedStatus& record, uint32_t& kind) noexcept {
	switch (record.metadata.kind) {
	case Records::Kind::Regular: kind = DARLING_RECORDED_KIND_REGULAR; break;
	case Records::Kind::Directory: kind = DARLING_RECORDED_KIND_DIRECTORY; break;
	case Records::Kind::Symlink: kind = DARLING_RECORDED_KIND_SYMLINK; break;
	default: return -EOPNOTSUPP;
	}
	return 0;
}

inline int projectStatFields(const RecordedStatus& record, int32_t device, uint64_t fileId,
	const GuestStatPolicy& policy, darling_recorded_regular_stat& output) noexcept {
	if (!record.backing) return -ENODATA;
	const auto& backing = *record.backing;
	if (!device || !fileId ||
		policy.source != GuestStatSource::BackingObservation ||
		backing.allocatedBlocks512 < 0 || backing.preferredBlockSize <= 0) return -EINVAL;
	darling_recorded_regular_stat candidate{};
	candidate.present = DARLING_RECORDED_STAT_BASE;
	candidate.device = device;
	candidate.inode = fileId;
	candidate.links = record.logicalLinks;
	candidate.size = record.nativeSize;
	candidate.blocks512 = static_cast<uint64_t>(backing.allocatedBlocks512);
	candidate.block_size = static_cast<uint64_t>(backing.preferredBlockSize);
	candidate.uid = record.metadata.uid;
	candidate.gid = record.metadata.gid;
	candidate.permissions = record.metadata.mode;
	candidate.flags = policy.flags;
	candidate.generation = policy.generation;
	auto assign = [](const BackingTimestamp& source, darling_recorded_stat_time& target) {
		if (source.nanoseconds < 0 || source.nanoseconds >= 1000000000) return false;
		target = {source.seconds, static_cast<int32_t>(source.nanoseconds)};
		return true;
	};
	if (!assign(backing.accessTime, candidate.access) ||
		!assign(backing.modificationTime, candidate.modification) ||
		!assign(backing.changeTime, candidate.change)) return -EINVAL;
	if (!backing.birthStatus || (*backing.birthStatus == 0) != backing.birthTime.has_value() ||
		*backing.birthStatus > 0) return -EINVAL;
	if (backing.birthTime) {
		if (!assign(*backing.birthTime, candidate.birth)) return -EINVAL;
		candidate.present |= DARLING_RECORDED_STAT_BIRTH;
	}
	// Missing native birth time remains explicitly absent. Preserve the
	// original query error in RecordedStatus; the wide ABI supplies zero.
	// Use the same structural contract as the RPC producer and consumer.
	// Do not report success for fields that cannot be transported.
	if (!darling_recorded_regular_stat_valid_transport(&candidate)) return -EINVAL;
	output = candidate;
	return 0;
}
}
// Only an authority-produced, explicitly policy-bound read-only status is
// eligible. This is a trusted internal value projection, not authorization,
// RPC serialization, a public stat call or a claim of namespace uniqueness.
inline int recordedStatFields(const RecordedStatus& record, darling_recorded_regular_stat& output) noexcept {
	if (!record.readOnlyGuestIdentity || !record.readOnlyObjectOrdinal ||
		!record.readOnlyGuestStatPolicy || !record.backing) return -ENODATA;
	const auto& identity = *record.readOnlyGuestIdentity;
	const auto& policy = *record.readOnlyGuestStatPolicy;
	if (identity.fileId != *record.readOnlyObjectOrdinal || record.writableFileNumber || record.writableReporting)
		return -EINVAL;
	return detail::projectStatFields(record, identity.device, identity.fileId, policy, output);
}
inline int recordedRegularStat(const RecordedStatus& record, darling_recorded_regular_stat& output) noexcept {
	if (record.metadata.kind != Records::Kind::Regular) return -EOPNOTSUPP;
	return recordedStatFields(record, output);
}

inline int recordedPathStat(const RecordedStatus& record, darling_recorded_path_stat& output,
	bool regularOnly = false) noexcept {
	// The original regular-only operation rejects an unsupported kind before
	// inspecting optional reporting fields. Typed lookup shares the projection
	// without changing that refusal precedence for existing callers.
	if (regularOnly && record.metadata.kind != Records::Kind::Regular) return -EOPNOTSUPP;
	darling_recorded_path_stat candidate{};
	if (int error = detail::projectKind(record, candidate.kind); error) return error;
	if (int error = recordedStatFields(record, candidate.fields); error) return error;
	output = candidate;
	return 0;
}
// Internal observations only. Writable numbers never qualify a record for
// the read-only path or grant access to the underlying object.
inline int developmentWritablePathStat(const RecordedStatus& record, darling_recorded_path_stat& output) noexcept {
	darling_recorded_path_stat candidate{};
	if (int error = detail::projectKind(record, candidate.kind); error) return error;
	if (!record.writableReporting || !record.writableFileNumber || !record.backing) return -ENODATA;
	const auto& selection = *record.writableReporting;
	if (record.readOnlyObjectOrdinal || record.readOnlyGuestIdentity || record.readOnlyGuestStatPolicy ||
		selection.device <= 0) return -EINVAL;
	if (int error = detail::projectStatFields(record, selection.device, *record.writableFileNumber,
		selection.policy, candidate.fields); error) return error;
	output = candidate;
	return 0;
}
}
#endif
