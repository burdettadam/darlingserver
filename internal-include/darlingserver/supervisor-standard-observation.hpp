// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef DARLINGSERVER_SUPERVISOR_STANDARD_OBSERVATION_HPP
#define DARLINGSERVER_SUPERVISOR_STANDARD_OBSERVATION_HPP

#include <darlingserver/process-lifetime.hpp>
#include <darlingserver/supervisor-standard-protocol.hpp>
#include <darlingserver/utility.hpp>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <utility>

namespace DarlingServer {
class RetainedImageMemory;
class ReplacementImageMemoryCapture;

// Metadata returned by the already-configured native startup supervisor for
// one exact image and phase. This retains its private capture capability and
// memory owner and the original supervisor's socket peer pidfd. A cached
// receipt expires with that process, even if a different task holds the socket.
// Separate Admit and Confirm observations may surround an ordinary owned plan.
// Neither proves descriptor-table quiescence or authorizes restricted repair,
// observer reset, or a credential transition.
class SupervisorStandardObservation final {
	friend class ReplacementImageMemoryCapture;
	friend class ExecStandardPlan;
public:
	using Binding = SupervisorStandardProtocol::Binding;
	using Slot = SupervisorStandardProtocol::Slot;
	using Slots = SupervisorStandardProtocol::Slots;
	static constexpr size_t requestSize = SupervisorStandardProtocol::requestSize;
	static constexpr size_t responseSize = SupervisorStandardProtocol::responseSize;
	static constexpr auto sameBinding = SupervisorStandardProtocol::sameBinding;
	const Binding& binding() const noexcept { return _binding; }
	const Slots& slots() const noexcept { return _slots; }
	bool hasStartupSources() const noexcept {
		for (const auto& source : _startupSources) if (source.fd() < 3) return false;
		return true;
	}
	bool matches(const std::shared_ptr<ReplacementImageMemoryCapture>& capture,
		const std::shared_ptr<const RetainedImageMemory>& image, const Binding& selected) const noexcept {
		return _capture == capture && !_capture.owner_before(capture) && !capture.owner_before(_capture) &&
			_image == image && !_image.owner_before(image) && !image.owner_before(_image) &&
			sameBinding(_binding, selected) && processLifetimeStatus(_supervisorLifetime.fd()) == 0;
	}

private:
	const Binding _binding;
	const Slots _slots;
	const std::shared_ptr<ReplacementImageMemoryCapture> _capture;
	const std::shared_ptr<const RetainedImageMemory> _image;
	const FD _supervisorLifetime;
	const std::array<FD, 3> _startupSources;
	SupervisorStandardObservation(const Binding& binding, Slots slots,
		std::shared_ptr<ReplacementImageMemoryCapture> capture,
		std::shared_ptr<const RetainedImageMemory> image, FD supervisorLifetime,
		std::array<FD, 3> startupSources = {}):
		_binding(binding), _slots(std::move(slots)), _capture(std::move(capture)), _image(std::move(image)),
		_supervisorLifetime(std::move(supervisorLifetime)), _startupSources(std::move(startupSources)) {}
};
}
#endif
