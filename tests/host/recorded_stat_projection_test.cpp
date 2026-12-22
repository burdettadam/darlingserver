#include <darlingserver/recorded-stat-projection.hpp>
#include <cstdlib>
#include <iostream>

using namespace DarlingServer::Filesystem;

static void require(bool condition, const char* message) {
	if (!condition) {
		std::cerr << "FAIL: " << message << '\n';
		std::exit(1);
	}
}

int main() {
	const GuestStatPolicy policy{GuestStatSource::BackingObservation, 0, 0};
	RecordedStatus record{{}, {Records::Kind::Regular, 0xfffffffeu, 42, 04750, 0}, 2, 15};
	record.backing = BackingStatObservations{{1, 2}, {3, 4}, {5, 6}, 8, 4096, std::nullopt, -ENODATA};
	record.readOnlyObjectOrdinal = 12;
	record.readOnlyGuestIdentity = ReadonlyGuestObjectIdentity{9, 12};
	record.readOnlyGuestStatPolicy = policy;
	for (bool writable : {false, true}) {
		if (writable) {
			record.readOnlyObjectOrdinal.reset();
			record.readOnlyGuestIdentity.reset();
			record.readOnlyGuestStatPolicy.reset();
			record.writableFileNumber = 12;
			record.writableReporting = GuestReportingSelection{9, policy};
		}
		auto project = [&](darling_recorded_path_stat& out) {
			return writable ? developmentWritablePathStat(record, out) : recordedPathStat(record, out);
		};
		darling_recorded_path_stat out{};
		require(project(out) == 0 && darling_recorded_path_stat_valid_transport(&out), "valid record projects");
		require(out.fields.uid == 0xfffffffeu && out.fields.gid == 42 &&
			out.fields.permissions == 04750 && out.fields.links == 2 && out.fields.inode == 12,
			"owner, mode and hard-link identity preserved");
		const auto metadata = record.metadata;
		for (int invalid = 0; invalid < 3; ++invalid) {
			record.metadata = metadata;
			if (invalid == 0) record.metadata.uid = UINT32_MAX;
			if (invalid == 1) record.metadata.gid = UINT32_MAX;
			if (invalid == 2) record.metadata.mode = 010000;
			out.kind = 99;
			out.fields.uid = 123;
			require(project(out) == -EINVAL, "invalid record rejected before transport");
			require(out.kind == 99 && out.fields.uid == 123, "failed projection leaves output unchanged");
		}
		record.metadata = metadata;
	}
	std::cout << "PASS: recorded ownership projection\n";
}
