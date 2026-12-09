#ifndef DARLINGSERVER_RECORDED_STAT_PROJECTION_HPP
#define DARLINGSERVER_RECORDED_STAT_PROJECTION_HPP

#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/recorded-regular-stat.h>
#include <cerrno>

namespace DarlingServer::Filesystem {

// Only an authority-produced, explicitly policy-bound read-only status is
// eligible. This is a trusted internal value projection, not authorization,
// RPC serialization, a public stat call or a claim of namespace uniqueness.
inline int recordedStatFields(const RecordedStatus& record, darling_recorded_regular_stat& output) noexcept {
	if (!record.readOnlyGuestIdentity || !record.readOnlyObjectOrdinal ||
		!record.readOnlyGuestStatPolicy || !record.backing) return -ENODATA;
	const auto& identity = *record.readOnlyGuestIdentity;
	const auto& policy = *record.readOnlyGuestStatPolicy;
	const auto& backing = *record.backing;
	if (!identity.device || !identity.fileId || identity.fileId != *record.readOnlyObjectOrdinal ||
		policy.source != ReadonlyGuestStatSource::BackingObservation ||
		backing.allocatedBlocks512 < 0 || backing.preferredBlockSize <= 0) return -EINVAL;
	darling_recorded_regular_stat candidate{};
	candidate.present = DARLING_RECORDED_STAT_BASE;
	candidate.device = identity.device;
	candidate.inode = identity.fileId;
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
	output = candidate;
	return 0;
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
	switch (record.metadata.kind) {
	case Records::Kind::Regular: candidate.kind = DARLING_RECORDED_KIND_REGULAR; break;
	case Records::Kind::Directory: candidate.kind = DARLING_RECORDED_KIND_DIRECTORY; break;
	case Records::Kind::Symlink: candidate.kind = DARLING_RECORDED_KIND_SYMLINK; break;
	default: return -EOPNOTSUPP;
	}
	if (int error = recordedStatFields(record, candidate.fields); error) return error;
	output = candidate;
	return 0;
}
}
#endif
