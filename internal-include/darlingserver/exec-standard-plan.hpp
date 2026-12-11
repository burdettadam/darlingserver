// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef DARLINGSERVER_EXEC_STANDARD_PLAN_HPP
#define DARLINGSERVER_EXEC_STANDARD_PLAN_HPP

#include <darlingserver/exec-standard-descriptors.hpp>
#include <darlingserver/supervisor-standard-observation.hpp>
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <memory>
#include <utility>

namespace DarlingServer {
class Process;

// An ordinary preservation plan owns the exact objects received at Admit.
// Duplicating these references preserves open-file-description state without
// reopening a table identity or retaining any extra endpoint after the attempt.
// It does not attest native exec, serialize the native descriptor table, or
// authorize restricted startup. Only the accepted Process transaction publishes
// a plan after its independent observation and existing table classification.
class ExecStandardPlan final {
	friend class Process;
	const std::shared_ptr<const Filesystem::ExecStandardDescriptors> _standards;
	const std::shared_ptr<const SupervisorStandardObservation> _supervisor;
	const std::shared_ptr<FD> _lifetime;
	const std::array<FD, 3> _sources;

	ExecStandardPlan(std::shared_ptr<const Filesystem::ExecStandardDescriptors> standards,
		std::shared_ptr<const SupervisorStandardObservation> supervisor, std::shared_ptr<FD> lifetime,
		std::array<FD, 3> sources): _standards(std::move(standards)),
		_supervisor(std::move(supervisor)), _lifetime(std::move(lifetime)), _sources(std::move(sources)) {}

	template <typename T>
	static bool sameOwner(const std::shared_ptr<T>& left, const std::shared_ptr<T>& right) noexcept {
		return left == right && !left.owner_before(right) && !right.owner_before(left);
	}

public:
	ExecStandardPlan(const ExecStandardPlan&) = delete;
	ExecStandardPlan& operator=(const ExecStandardPlan&) = delete;

	const std::shared_ptr<const Filesystem::ExecStandardDescriptors>& standards() const noexcept { return _standards; }
	bool matches(const std::shared_ptr<const Filesystem::ExecStandardDescriptors>& standards,
		const std::shared_ptr<const SupervisorStandardObservation>& supervisor,
		const std::shared_ptr<FD>& lifetime) const noexcept {
		return sameOwner(_standards, standards) && sameOwner(_supervisor, supervisor) &&
			sameOwner(_lifetime, lifetime);
	}

	uint32_t openMask() const noexcept {
		uint32_t mask = 0;
		for (size_t index = 0; index < _sources.size(); ++index)
			if (_sources[index].fd() >= 0) mask |= UINT32_C(1) << index;
		return mask;
	}

	// Pure checks only: the caller may use this while its Process state is
	// locked. Native object inspection already happened on the blocking lane.
	int status() const noexcept {
		if (!_standards || !_standards->captured() || !_supervisor || !_lifetime) return -EPROTO;
		for (size_t index = 0; index < _sources.size(); ++index) {
			const auto& slot = _standards->slots()[index];
			const int descriptor = _sources[index].fd();
			if (slot.native.open != (descriptor >= 0)) return -ESTALE;
			if (!slot.native.open) {
				if (slot.kind != Filesystem::ExecStandardDescriptors::Kind::Closed) return -ESTALE;
				continue;
			}
			if (descriptor < 3) return -EPROTO;
			// A preserved post-exec alias has no CLOEXEC bit. Unknown native
			// objects keep their ordinary behavior outside this explicit option.
			if (slot.native.descriptorFlags) return -EOPNOTSUPP;
			switch (slot.kind) {
				case Filesystem::ExecStandardDescriptors::Kind::NativePipe:
					if (!slot.nativePipe) return -ESTALE;
					break;
				case Filesystem::ExecStandardDescriptors::Kind::ReadonlyLease:
					if (!slot.lease) return -ESTALE;
					break;
				case Filesystem::ExecStandardDescriptors::Kind::NativeNull:
					if (!slot.nativeNull) return -ESTALE;
					break;
				default: return -EOPNOTSUPP;
			}
		}
		return 0;
	}

	// Run outside native Process/task locks. A later duplication failure leaves
	// every output untouched and retires all partial references locally.
	int duplicate(std::array<FD, 3>& output) const noexcept {
		for (const auto& descriptor : output) if (descriptor.fd() != -1) return -EBUSY;
		std::array<FD, 3> candidate;
		for (size_t index = 0; index < _sources.size(); ++index) {
			if (_sources[index].fd() == -1) continue;
			int descriptor;
			do { descriptor = fcntl(_sources[index].fd(), F_DUPFD_CLOEXEC, 3); }
			while (descriptor < 0 && errno == EINTR);
			if (descriptor < 0) return -errno;
			candidate[index] = FD(descriptor);
		}
		output = std::move(candidate);
		return 0;
	}
};
}

#endif
