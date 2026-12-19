#ifndef DARLINGSERVER_READONLY_GUEST_STAT_POLICY_HPP
#define DARLINGSERVER_READONLY_GUEST_STAT_POLICY_HPP

#include <cstdint>
#include <optional>

namespace DarlingServer::Filesystem {

// Explicit internal reporting policy for a selected view, not a guest
// mutation grant or installation declaration. The caller must deliberately
// select backing time/allocation observations and authored flags/generation.
// An immutable volume does not implicitly mean UF_IMMUTABLE or st_gen.
enum class GuestStatSource { BackingObservation = 1 };
struct GuestStatPolicy {
	GuestStatSource source;
	uint32_t flags, generation;
	bool operator==(const GuestStatPolicy& other) const noexcept {
		return source == other.source && flags == other.flags && generation == other.generation;
	}
};
// One explicitly selected reporting identity and policy. This is not a
// reservation in a native device namespace or an authorization capability.
struct GuestReportingSelection {
	int32_t device;
	GuestStatPolicy policy;
	bool valid() const noexcept {
		return device != 0 && policy.source == GuestStatSource::BackingObservation;
	}
};
// Retain the existing read-only API names.
using ReadonlyGuestStatSource = GuestStatSource;
using ReadonlyGuestStatPolicy = GuestStatPolicy;
using ReadonlyGuestReportingSelection = GuestReportingSelection;
}
#endif
