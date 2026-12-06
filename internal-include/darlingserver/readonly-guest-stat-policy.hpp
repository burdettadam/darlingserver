#ifndef DARLINGSERVER_READONLY_GUEST_STAT_POLICY_HPP
#define DARLINGSERVER_READONLY_GUEST_STAT_POLICY_HPP

#include <cstdint>
#include <optional>

namespace DarlingServer::Filesystem {

// Explicit internal reporting policy for a read-only view, not a guest
// mutation grant or installation declaration. The caller must deliberately
// select backing time/allocation observations and authored flags/generation.
// An immutable volume does not implicitly mean UF_IMMUTABLE or st_gen.
enum class ReadonlyGuestStatSource { BackingObservation = 1 };
struct ReadonlyGuestStatPolicy {
	ReadonlyGuestStatSource source;
	uint32_t flags, generation;
	bool operator==(const ReadonlyGuestStatPolicy& other) const noexcept {
		return source == other.source && flags == other.flags && generation == other.generation;
	}
};
// One explicitly selected reporting identity and policy. This is not a
// reservation in a native device namespace or an authorization capability.
struct ReadonlyGuestReportingSelection {
	int32_t device;
	ReadonlyGuestStatPolicy policy;
	bool valid() const noexcept {
		return device != 0 && policy.source == ReadonlyGuestStatSource::BackingObservation;
	}
};
}
#endif
