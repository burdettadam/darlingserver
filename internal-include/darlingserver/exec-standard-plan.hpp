// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef DARLINGSERVER_EXEC_STANDARD_PLAN_HPP
#define DARLINGSERVER_EXEC_STANDARD_PLAN_HPP

#include <darlingserver/exec-standard-descriptors.hpp>
#include <darlingserver/native-null.hpp>
#include <darlingserver/native-pipe.hpp>
#include <darlingserver/supervisor-standard-observation.hpp>
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <memory>
#include <new>
#include <sys/stat.h>
#include <utility>

namespace DarlingServer {
class Process;

// A disposition plan owns the exact open objects received at Admit. An internal
// repair plan additionally fills closed slots from the trusted startup's pinned
// null resource; it never reopens a pathname or replaces an existing open slot.
// This supplies owned resources, not native descriptor-table quiescence, an
// observer reset, or authority to enter restricted startup. Only the accepted
// Process transaction publishes a plan after its independent observation and
// existing table classification. Ordinary startup selects preservation only.
class ExecStandardPlan final {
	friend class Process;
public:
	enum class Mode { PreserveExisting, RepairClosed };

private:
	const std::shared_ptr<const Filesystem::ExecStandardDescriptors> _standards;
	const std::shared_ptr<const SupervisorStandardObservation> _supervisor;
	const std::shared_ptr<FD> _lifetime;
	const Mode _mode;
	const std::shared_ptr<const NativeNull> _nullDevice;
	const uint32_t _repairMask;
	const std::array<Filesystem::ExecStandardDescriptors::NativeObservation, 3> _repairs;
	const std::array<FD, 3> _sources;

	ExecStandardPlan(std::shared_ptr<const Filesystem::ExecStandardDescriptors> standards,
		std::shared_ptr<const SupervisorStandardObservation> supervisor, std::shared_ptr<FD> lifetime,
		Mode mode, std::shared_ptr<const NativeNull> nullDevice, uint32_t repairMask,
		std::array<Filesystem::ExecStandardDescriptors::NativeObservation, 3> repairs,
		std::array<FD, 3> sources): _standards(std::move(standards)),
		_supervisor(std::move(supervisor)), _lifetime(std::move(lifetime)), _mode(mode),
		_nullDevice(std::move(nullDevice)), _repairMask(repairMask), _repairs(std::move(repairs)),
		_sources(std::move(sources)) {}

	// Run on the existing blocking lane. The call takes the candidate sources;
	// failure retires them locally and preserves output. The admitted snapshot
	// is classified under Process locks only after native preparation finishes.
	// No RPC field selects a mode or supplies the startup null authority.
	static int prepare(Mode mode,
		std::shared_ptr<const Filesystem::ExecStandardDescriptors> standards,
		std::shared_ptr<const SupervisorStandardObservation> supervisor, std::shared_ptr<FD> lifetime,
		std::shared_ptr<const NativeNull> nullDevice, std::array<FD, 3> sources,
		std::shared_ptr<const ExecStandardPlan>& output) noexcept {
		if (output) return -EBUSY;
		if (mode != Mode::PreserveExisting && mode != Mode::RepairClosed) return -EINVAL;
		if (mode == Mode::PreserveExisting && nullDevice) return -EINVAL;
		if (!standards || !supervisor || !lifetime || (mode == Mode::RepairClosed && !nullDevice))
			return -EPROTO;
		uint32_t repairMask = 0;
		std::array<Filesystem::ExecStandardDescriptors::NativeObservation, 3> repairs{};
		for (size_t index = 0; index < sources.size(); ++index) {
			if (sources[index].fd() != -1 || mode == Mode::PreserveExisting) continue;
			if (int error = nullDevice->duplicate(sources[index])) return error;
			struct stat metadata{};
			int result;
			do { result = fstat(sources[index].fd(), &metadata); } while (result < 0 && errno == EINTR);
			if (result < 0) return -errno;
			do { result = fcntl(sources[index].fd(), F_GETFL); } while (result < 0 && errno == EINTR);
			if (result < 0) return -errno;
			if (!nullDevice->matches(metadata.st_dev, metadata.st_ino, metadata.st_mode,
				metadata.st_rdev, result)) return -ESTALE;
			auto& repaired = repairs[index];
			repaired.open = true;
			// The private reply reference has CLOEXEC; installation into the
			// child's standard slot must produce an alias with no guest flags.
			repaired.descriptorFlags = 0;
			repaired.statusFlags = result;
			repaired.device = metadata.st_dev;
			repaired.inode = metadata.st_ino;
			repaired.mode = metadata.st_mode;
			repaired.specialDevice = metadata.st_rdev;
			repairMask |= UINT32_C(1) << index;
		}
		try {
			auto candidate = std::shared_ptr<const ExecStandardPlan>(new ExecStandardPlan(
				std::move(standards), std::move(supervisor), std::move(lifetime), mode,
				std::move(nullDevice), repairMask, std::move(repairs), std::move(sources)));
			output = std::move(candidate);
			return 0;
		} catch (const std::bad_alloc&) { return -ENOMEM; }
	}

	template <typename T>
	static bool sameOwner(const std::shared_ptr<T>& left, const std::shared_ptr<T>& right) noexcept {
		return left == right && !left.owner_before(right) && !right.owner_before(left);
	}

	static bool sameNative(const Filesystem::ExecStandardDescriptors::NativeObservation& left,
		const Filesystem::ExecStandardDescriptors::NativeObservation& right) noexcept {
		return left.open == right.open && left.descriptorFlags == right.descriptorFlags &&
			left.statusFlags == right.statusFlags && left.device == right.device && left.inode == right.inode &&
			left.mode == right.mode && left.specialDevice == right.specialDevice;
	}

	static bool sameSlot(const Filesystem::ExecStandardDescriptors::Slot& left,
		const Filesystem::ExecStandardDescriptors::Slot& right) noexcept {
		return sameNative(left.native, right.native) && left.kind == right.kind &&
			left.access == right.access && left.serial == right.serial && bool(left.object) == bool(right.object) &&
			left.description == right.description && left.directoryDescription == right.directoryDescription &&
			left.lease == right.lease && left.nativePipe == right.nativePipe && left.nativeNull == right.nativeNull;
	}

public:
	ExecStandardPlan(const ExecStandardPlan&) = delete;
	ExecStandardPlan& operator=(const ExecStandardPlan&) = delete;

	Mode mode() const noexcept { return _mode; }
	uint32_t repairMask() const noexcept { return _repairMask; }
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
		if (_repairMask & ~UINT32_C(7)) return -EPROTO;
		if ((_mode == Mode::PreserveExisting && (_nullDevice || _repairMask)) ||
			(_mode == Mode::RepairClosed && !_nullDevice) ||
			(_mode != Mode::PreserveExisting && _mode != Mode::RepairClosed)) return -EPROTO;
		for (size_t index = 0; index < _sources.size(); ++index) {
			const auto& slot = _standards->slots()[index];
			const int descriptor = _sources[index].fd();
			if (_repairMask & (UINT32_C(1) << index)) {
				if (_mode != Mode::RepairClosed || slot.native.open ||
					slot.kind != Filesystem::ExecStandardDescriptors::Kind::Closed) return -ESTALE;
				if (descriptor < 3) return -EPROTO;
				const auto& repaired = _repairs[index];
				if (!repaired.open || repaired.descriptorFlags || !_nullDevice->matches(repaired.device,
					repaired.inode, repaired.mode, repaired.specialDevice, repaired.statusFlags)) return -ESTALE;
				continue;
			}
			if (slot.native.open != (descriptor >= 0)) return -ESTALE;
			if (!slot.native.open) {
				if (slot.kind != Filesystem::ExecStandardDescriptors::Kind::Closed) return -ESTALE;
				if (_mode == Mode::RepairClosed) return -ESTALE;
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

	// Run on the blocking lane before accepting a replay or Confirm. Equal
	// stat fields cannot distinguish a second open of the same device from
	// an alias of the descriptor retained by Admit.
	enum class AliasPhase { AdmitReplay, Confirm };
	int verifyAliases(const std::array<FD, 3>& received, AliasPhase phase = AliasPhase::Confirm) const noexcept {
#ifdef F_DUPFD_QUERY
		constexpr int query = F_DUPFD_QUERY;
#else
		// Linux UAPI F_LINUX_SPECIFIC_BASE + 3 on older libc headers.
		constexpr int query = 1027;
#endif
		for (size_t i = 0; i < received.size(); ++i) {
			const int source = _sources[i].fd(), candidate = received[i].fd();
			// Replay must reproduce the original empty slot. Only Confirm
			// can attest to the newly installed null alias.
			const bool repaired = _repairMask & (UINT32_C(1) << i);
			if (repaired && phase == AliasPhase::AdmitReplay) {
				if (candidate >= 0) return -ESTALE;
				continue;
			}
			if (source < 0 && candidate < 0) continue;
			if (source < 0 || candidate < 0) return -ESTALE;
			int result;
			do { result = fcntl(source, query, candidate); } while (result < 0 && errno == EINTR);
			if (result < 0) return errno == EINVAL ? -EOPNOTSUPP : -errno;
			if (result != 1) return -ESTALE;
			// F_SETFL affects all aliases without changing their identity.
			do { result = fcntl(source, F_GETFL); } while (result < 0 && errno == EINTR);
			if (result < 0) return -errno;
			const auto& expected = repaired ? _repairs[i] : _standards->slots()[i].native;
			if (result != expected.statusFlags) return -ESTALE;
		}
		return 0;
	}

	// Pure slot comparison after independent Confirm inspection/classification.
	// Process separately verifies its exact session, attachment, image, attempt,
	// supervisor phase and lifetime binding before accepting the confirmation.
	bool matchesConfirmedSlots(const Filesystem::ExecStandardDescriptors& confirmed) const noexcept {
		if (status() || !confirmed.captured()) return false;
		if (_mode == Mode::PreserveExisting) return _standards->sameObservation(confirmed);
		for (size_t index = 0; index < _sources.size(); ++index) {
			const auto& slot = confirmed.slots()[index];
			if (!(_repairMask & (UINT32_C(1) << index))) {
				if (!sameSlot(_standards->slots()[index], slot)) return false;
				continue;
			}
			if (!sameNative(_repairs[index], slot.native) ||
				slot.kind != Filesystem::ExecStandardDescriptors::Kind::NativeNull ||
				!sameOwner(slot.nativeNull, _nullDevice) ||
				slot.access != (NativePipe::readAccess | NativePipe::writeAccess) || slot.serial || slot.object ||
				slot.description || slot.directoryDescription || slot.lease || slot.nativePipe) return false;
		}
		return true;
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
