// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef DARLINGSERVER_SUPERVISOR_STANDARD_OBSERVATION_HPP
#define DARLINGSERVER_SUPERVISOR_STANDARD_OBSERVATION_HPP

#include <darlingserver/process-lifetime.hpp>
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
public:
	struct Binding {
		uint32_t format = 3;
		int32_t nativeProcess = -1;
		uint64_t processIdentity = UINT64_MAX;
		uint64_t imageSequence = 0;
		uint64_t attempt = 0;
		uint32_t phase = 2;
		uint32_t reserved = 0;
	};
	struct Slot {
		uint32_t present = 0;
		uint32_t descriptorFlags = 0;
		uint32_t statusFlags = 0;
		uint32_t mode = 0;
		uint64_t device = 0;
		uint64_t inode = 0;
		uint64_t specialDevice = 0;
	};
	using Slots = std::array<Slot, 3>;
	static_assert(sizeof(Binding) == 40 && offsetof(Binding, reserved) == 36,
		"fixed native supervisor observation binding");
	static_assert(sizeof(Slot) == 40 && offsetof(Slot, device) == 16,
		"fixed native supervisor standard-slot row");
	static constexpr size_t requestSize = 40;
	static constexpr size_t responseSize = 160;

	static bool sameBinding(const Binding& left, const Binding& right) noexcept {
		return left.format == right.format && left.nativeProcess == right.nativeProcess &&
			left.processIdentity == right.processIdentity && left.imageSequence == right.imageSequence &&
			left.attempt == right.attempt && left.phase == right.phase && left.reserved == right.reserved;
	}
	const Binding& binding() const noexcept { return _binding; }
	const Slots& slots() const noexcept { return _slots; }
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
	SupervisorStandardObservation(const Binding& binding, Slots slots,
		std::shared_ptr<ReplacementImageMemoryCapture> capture,
		std::shared_ptr<const RetainedImageMemory> image, FD supervisorLifetime):
		_binding(binding), _slots(std::move(slots)), _capture(std::move(capture)), _image(std::move(image)),
		_supervisorLifetime(std::move(supervisorLifetime)) {}
};
}
#endif
