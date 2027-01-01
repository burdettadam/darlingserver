// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef _DARLINGSERVER_EXEC_STANDARD_DESCRIPTORS_HPP_
#define _DARLINGSERVER_EXEC_STANDARD_DESCRIPTORS_HPP_

#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/utility.hpp>
#include <darlingserver/native-standard-metadata.hpp>
#include <darlingserver/supervisor-standard-observation.hpp>
#include <array>
#include <cstdint>
#include <memory>
#include <sys/types.h>

namespace DarlingServer { class Process; class NativePipe; class NativeNull; }
namespace DarlingServer::Filesystem {
class ProcessState;
class ReadonlyDescriptorLease;
class RegularOpenDescription;
class DirectoryOpenDescription;

// One phase's bounded observation, retained by its existing exec attempt. The
// producer labels native slots 0/1/2, while Server independently inspects each
// received kernel object and joins only provenance already in its Process table.
// Neither those labels nor the producer's per-alias flags independently prove
// actual native slot ownership or authorize a restricted credential transition.
// Native exec still applies per-alias CLOEXEC; these observations neither repair
// closed slots nor alter surviving descriptors. Public descriptor contract:
// https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/execve.2.html
class ExecStandardDescriptors {
	friend class DarlingServer::Process;
public:
	static constexpr size_t count = 3;
	enum class Kind { Closed, NativePipe, ReadonlyLease, UnsupportedNative, NativeNull, SessionReplica };
	using NativeObservation = NativeStandardMetadata;
	struct Observation {
		std::array<NativeObservation, count> slots{};
		std::array<bool, count> sessionReplicas{};
	};
	struct Slot {
		NativeObservation native;
		Kind kind = Kind::Closed;
		uint32_t access = 0;
		uint64_t serial = 0;
		RecordedReference object;
		std::shared_ptr<RegularOpenDescription> description;
		std::shared_ptr<DirectoryOpenDescription> directoryDescription;
		std::shared_ptr<ReadonlyDescriptorLease> lease;
		std::shared_ptr<DarlingServer::NativePipe> nativePipe;
		std::shared_ptr<const DarlingServer::NativeNull> nativeNull;
	};

	template <typename T>
	static bool sameOwner(const std::shared_ptr<T>& left, const std::shared_ptr<T>& right) noexcept {
		return left == right && !left.owner_before(right) && !right.owner_before(left);
	}

	static bool sameNative(const NativeObservation& left,
		const NativeObservation& right) noexcept {
		return left.open == right.open && left.descriptorFlags == right.descriptorFlags &&
			left.statusFlags == right.statusFlags && left.device == right.device && left.inode == right.inode &&
			left.mode == right.mode && left.specialDevice == right.specialDevice;
	}

	static bool sameSlot(const Slot& left,
		const Slot& right) noexcept {
		return sameNative(left.native, right.native) && left.kind == right.kind &&
			left.access == right.access && left.serial == right.serial && left.object.sameReference(right.object) &&
			sameOwner(left.description, right.description) && sameOwner(left.directoryDescription, right.directoryDescription) &&
			sameOwner(left.lease, right.lease) && sameOwner(left.nativePipe, right.nativePipe) &&
			sameOwner(left.nativeNull, right.nativeNull);
	}

	// Compare the native sample to the independent supervisor reply before
	// narrowing wire fields or classifying a single snapshot under the lock.
	static bool matchesSupervisor(const Observation& sample,
		const SupervisorStandardObservation::Slots& slots) noexcept {
		for (size_t i = 0; i < count; ++i) {
			const auto& native = sample.slots[i];
			const auto& remote = slots[i];
			if (remote.present != static_cast<uint32_t>(native.open) ||
				remote.descriptorFlags != native.descriptorFlags || native.statusFlags < 0 ||
				remote.statusFlags != static_cast<uint32_t>(native.statusFlags) ||
				remote.device != native.device || remote.inode != native.inode ||
				remote.mode != native.mode || remote.specialDevice != native.specialDevice) return false;
		}
		return true;
	}

	// Metadata inspection may block and belongs on the existing blocking lane.
	// Inputs stay owned by the caller; no endpoint is retained by the snapshot.
	// Any refusal preserves output, including failure in a later slot.
	static int observe(const std::array<FD, count>& descriptors,
		const std::array<uint32_t, count>& flags, Observation& output) noexcept;

	const std::array<Slot, count>& slots() const noexcept { return _slots; }
	bool captured() const noexcept { return bool(_session); }
	bool matches(const std::shared_ptr<ProcessState>& session, uint64_t process,
		uint64_t attachment, uint64_t image, uint64_t attempt) const noexcept {
		return _session && sameOwner(_session, session) && _process == process &&
			_attachment == attachment && _image == image && _attempt == attempt;
	}
	// Bind belongs to the predecessor. Admit must describe its surviving
	// entries in the new image, with close-on-exec applied per descriptor.
	bool inheritsFrom(const ExecStandardDescriptors& bound,
		const SupervisorStandardObservation& supervisor) const noexcept {
		const auto& binding = supervisor.binding();
		if (!SupervisorStandardProtocol::validBinding(binding) || binding.phase != dserver_exec_startup_admit ||
			!matches(bound._session, binding.processIdentity, bound._attachment, binding.imageSequence, binding.attempt) ||
			bound._process != _process || bound._attempt != _attempt || bound._image >= _image) return false;
		Observation observed{};
		for (size_t i = 0; i < count; ++i) {
			const auto& before = bound._slots[i];
			const auto& after = _slots[i];
			if (before.native.descriptorFlags == DSERVER_EXEC_STANDARD_CLOEXEC) {
				if (!before.native.open || !sameSlot(after, Slot{})) return false;
			} else if (before.native.descriptorFlags || !sameSlot(after, before)) return false;
			observed.slots[i] = after.native;
		}
		return matchesSupervisor(observed, supervisor.slots());
	}

	bool sameObservation(const ExecStandardDescriptors& other) const noexcept;

private:
	std::shared_ptr<ProcessState> _session;
	uint64_t _process = 0, _attachment = 0, _image = 0, _attempt = 0;
	std::array<Slot, count> _slots{};
};
}
#endif
