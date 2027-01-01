// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef DARLINGSERVER_EXEC_STANDARD_PLAN_HPP
#define DARLINGSERVER_EXEC_STANDARD_PLAN_HPP

#include <darlingserver/exec-standard-descriptors.hpp>
#include <darlingserver/native-null.hpp>
#include <darlingserver/native-standard-snapshot.hpp>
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

// Ordinary startup preserves open descriptions. Restricted startup retains
// the original aliases for replay and issues independent descriptions for
// approved stream endpoints. Only the issued set may satisfy Confirm.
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
	const NativeStandardSnapshot _originals;
	const std::array<FD, 3> _sources;

	ExecStandardPlan(std::shared_ptr<const Filesystem::ExecStandardDescriptors> standards,
		std::shared_ptr<const SupervisorStandardObservation> supervisor, std::shared_ptr<FD> lifetime,
		Mode mode, std::shared_ptr<const NativeNull> nullDevice, uint32_t repairMask,
		std::array<Filesystem::ExecStandardDescriptors::NativeObservation, 3> repairs,
		NativeStandardSnapshot originals, std::array<FD, 3> sources): _standards(std::move(standards)),
		_supervisor(std::move(supervisor)), _lifetime(std::move(lifetime)), _mode(mode),
		_nullDevice(std::move(nullDevice)), _repairMask(repairMask), _repairs(std::move(repairs)),
		_originals(std::move(originals)), _sources(std::move(sources)) {}

	// Run on the existing blocking lane. The call takes the candidate sources;
	// failure retires them locally and preserves output. Repair needs the
	// classified Admit table before issue. Ordinary plans classify at publication.
	// No RPC field selects a mode or supplies the startup null authority.
	static int prepare(Mode mode,
		std::shared_ptr<const Filesystem::ExecStandardDescriptors> standards,
		std::shared_ptr<const SupervisorStandardObservation> supervisor, std::shared_ptr<FD> lifetime,
		std::shared_ptr<const NativeNull> nullDevice, std::array<FD, 3> sources,
		std::shared_ptr<const ExecStandardPlan>& output,
		const Filesystem::ExecStandardDescriptors* bound = nullptr) noexcept {
		if (output) return -EBUSY;
		if (mode != Mode::PreserveExisting && mode != Mode::RepairClosed) return -EINVAL;
		if (mode == Mode::PreserveExisting && nullDevice) return -EINVAL;
		if (!standards || !supervisor || !lifetime || (mode == Mode::RepairClosed && !nullDevice))
			return -EPROTO;
		const bool serviceIssued = supervisor->hasStartupSources();
		if (!serviceIssued) for (const auto& slot : supervisor->_startupSources)
			if (slot.fd() >= 0) return -ESTALE;
		if (serviceIssued && mode != Mode::RepairClosed) return -ESTALE;
		auto copyIssue = [&](size_t index) -> int {
			const int fd = supervisor->_startupSources[index].fd();
			if (fd < 3) return -ESTALE;
			int copy;
			do { copy = fcntl(fd, F_DUPFD_CLOEXEC, 3); } while (copy < 0 && errno == EINTR);
			if (copy < 0) return -errno;
			sources[index] = FD(copy);
			return 0;
		};
		using Kind = Filesystem::ExecStandardDescriptors::Kind;
		const bool detached = serviceIssued && bound && bound->captured() &&
			bound->slots()[0].kind == Kind::NativeNull;
		if (detached) {
			for (const auto& slot : bound->slots()) {
				if (slot.kind != Kind::NativeNull || slot.native.descriptorFlags ||
					slot.access != (NativePipe::readAccess | NativePipe::writeAccess) ||
					!Filesystem::ExecStandardDescriptors::sameOwner(slot.nativeNull, nullDevice)) return -ESTALE;
			}
		}
		uint32_t repairMask = 0;
		std::array<Filesystem::ExecStandardDescriptors::NativeObservation, 3> repairs{};
		NativeStandardSnapshot originals;
		for (size_t index = 0; mode == Mode::RepairClosed && index < sources.size(); ++index) {
			if (sources[index].fd() >= 0) {
				// Only use the immutable Bind owner to create new stream endpoints.
				if (!bound || !bound->captured()) return -ESTALE;
				const auto& slot = bound->slots()[index];
				if (int error = originals.record(index, std::move(sources[index]))) return error;
				const int fd = originals.slots[index].fd(), flags = originals.flags[index];
				struct stat info{};
				if (fstat(fd, &info)) return -errno;
				if (!slot.native.open || slot.native.device != info.st_dev || slot.native.inode != info.st_ino ||
					slot.native.statusFlags != flags) return -ESTALE;
				if (detached) {
					if (int error = copyIssue(index)) return error;
					NativeStandardMetadata issued{};
					if (int error = NativeStandardMetadata::read(sources[index].fd(), 0, issued)) return error;
					if (!nullDevice->matches(issued.device, issued.inode, issued.mode, issued.specialDevice,
						issued.statusFlags) || issued.statusFlags != flags) return -ESTALE;
					repairs[index].statusFlags = issued.statusFlags;
					continue;
				}
				if (serviceIssued) {
					if (slot.kind != Kind::NativePipe ||
						!slot.nativePipe || !S_ISFIFO(info.st_mode) || !slot.nativePipe->matches(info.st_dev, info.st_ino) ||
						(flags & O_ACCMODE) != (index == 0 ? O_RDONLY : O_WRONLY) ||
						slot.access != (index == 0 ? NativePipe::readAccess : NativePipe::writeAccess)) return -ESTALE;
					if (int error = copyIssue(index)) return error;
					NativeStandardMetadata issued{};
					if (int error = NativeStandardMetadata::read(sources[index].fd(), 0, issued)) return error;
					if (!S_ISFIFO(issued.mode) || !slot.nativePipe->matches(issued.device, issued.inode) ||
						!NativePipe::sameEndpointFlags(flags, issued.statusFlags)) return -ESTALE;
					repairs[index].statusFlags = issued.statusFlags;
					continue;
				}
				// Keep aliases inside the new table (e.g. stderr redirected
				// to stdout) while separating them from the inherited set.
				for (size_t prior = 0; prior < index; ++prior) {
					if (originals.slots[prior].fd() < 0) continue;
					int alias = dserver_native_standard_verify_alias(originals.slots[prior].fd(), fd);
					if (alias == -ESTALE) continue;
					if (alias) return alias;
					if (bound->slots()[prior].kind != slot.kind ||
						!Filesystem::ExecStandardDescriptors::sameNative(bound->slots()[prior].native, slot.native))
						return -ESTALE;
					int copy = fcntl(sources[prior].fd(), F_DUPFD_CLOEXEC, 3);
					if (copy < 0) return -errno;
					sources[index] = FD(copy);
					repairs[index] = repairs[prior];
					break;
				}
				if (sources[index].fd() >= 0) continue;
				if (slot.kind == Kind::NativePipe && slot.nativePipe && S_ISFIFO(info.st_mode) &&
					slot.nativePipe->matches(info.st_dev, info.st_ino)) {
					if (int error = slot.nativePipe->privateEndpoint(flags, sources[index])) return error;
				} else if (slot.kind == Kind::NativeNull &&
					Filesystem::ExecStandardDescriptors::sameOwner(slot.nativeNull, nullDevice) &&
					nullDevice->matches(info.st_dev, info.st_ino, info.st_mode, info.st_rdev, flags)) {
					if (int error = nullDevice->duplicate(sources[index])) return error;
					if (fcntl(sources[index].fd(), F_SETFL, flags & O_NONBLOCK) < 0) return -errno;
				} else return -EOPNOTSUPP; // Never split a seekable shared offset.
				const int issued = NativeStandardSnapshot::readFlags(sources[index].fd());
				if (issued < 0) return issued;
				if (S_ISFIFO(info.st_mode) ? !NativePipe::sameEndpointFlags(flags, issued) : issued != flags)
					return -ESTALE;
				repairs[index].statusFlags = issued;
				continue;
			}
			if (serviceIssued) {
				if (int error = copyIssue(index)) return error;
			} else if (int error = nullDevice->duplicate(sources[index])) return error;
			struct stat metadata{};
			int result;
			do { result = fstat(sources[index].fd(), &metadata); } while (result < 0 && errno == EINTR);
			if (result < 0) return -errno;
			result = NativeStandardSnapshot::readFlags(sources[index].fd());
			if (result < 0) return result;
			if (!nullDevice->matches(metadata.st_dev, metadata.st_ino, metadata.st_mode,
				metadata.st_rdev, result)) return -ESTALE;
			if (int error = nullDevice->verifyIssuedFlags(result)) return error;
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
		if (detached) {
			if (int error = nullDevice->verifyDetached(originals)) return error;
		}
		if (serviceIssued) {
			if (int error = originals.verifyPrivateLayout(sources)) return error;
		}
		try {
			auto candidate = std::shared_ptr<const ExecStandardPlan>(new ExecStandardPlan(
				std::move(standards), std::move(supervisor), std::move(lifetime), mode,
				std::move(nullDevice), repairMask, std::move(repairs), std::move(originals), std::move(sources)));
			output = std::move(candidate);
			return 0;
		} catch (const std::bad_alloc&) { return -ENOMEM; }
	}

public:
	ExecStandardPlan(const ExecStandardPlan&) = delete;
	ExecStandardPlan& operator=(const ExecStandardPlan&) = delete;

	Mode mode() const noexcept { return _mode; }
	int authorityStatus(bool restricted, const std::shared_ptr<const NativeNull>& startupNull) const noexcept {
		if (!restricted) return _mode == Mode::PreserveExisting ? 0 : -EPERM;
		if (_mode != Mode::RepairClosed || openMask() != 7) return -EPERM;
		if (!startupNull || !Filesystem::ExecStandardDescriptors::sameOwner(_nullDevice, startupNull))
			return -ESTALE;
		return 0;
	}
	int verifyHandoff(const NativeStandardSnapshot& original, const NativeStandardSnapshot& installed) const noexcept {
		if (_mode != Mode::RepairClosed) return -EPERM;
		// Check both observations before querying live aliases. A later
		// restoration of mutable flags cannot erase a conflicting sample.
		if (original.flags != _originals.flags) return -ESTALE;
		for (size_t i = 0; i < _sources.size(); ++i) {
			const auto& admitted = _standards->slots()[i].native;
			if (original.flags[i] != admitted.statusFlags || original.descriptorFlags[i] != admitted.descriptorFlags ||
				installed.flags[i] != _repairs[i].statusFlags || installed.descriptorFlags[i]) return -ESTALE;
		}
		// After issue, only the private endpoints govern live status.
		if (int error = NativeStandardSnapshot::compareAliases(_originals.slots, original.slots)) return error;
		return installed.compare(_sources);
	}
	uint32_t repairMask() const noexcept { return _repairMask; }
	const std::shared_ptr<const Filesystem::ExecStandardDescriptors>& standards() const noexcept { return _standards; }
	bool matches(const std::shared_ptr<const Filesystem::ExecStandardDescriptors>& standards,
		const std::shared_ptr<const SupervisorStandardObservation>& supervisor,
		const std::shared_ptr<FD>& lifetime) const noexcept {
		return Filesystem::ExecStandardDescriptors::sameOwner(_standards, standards) &&
			Filesystem::ExecStandardDescriptors::sameOwner(_supervisor, supervisor) &&
			Filesystem::ExecStandardDescriptors::sameOwner(_lifetime, lifetime);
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
				case Filesystem::ExecStandardDescriptors::Kind::SessionReplica:
					if (_mode != Mode::PreserveExisting || !S_ISCHR(slot.native.mode) ||
							(slot.native.statusFlags & (O_PATH | O_ACCMODE)) != O_RDWR) return -EPERM;
					break;
				case Filesystem::ExecStandardDescriptors::Kind::NativePipe:
					if (!slot.nativePipe) return -ESTALE;
					break;
				case Filesystem::ExecStandardDescriptors::Kind::ReadonlyLease:
					if (_mode == Mode::RepairClosed) return -EOPNOTSUPP;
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
		if (phase != AliasPhase::AdmitReplay && phase != AliasPhase::Confirm) return -EINVAL;
		if (phase == AliasPhase::AdmitReplay && _mode == Mode::RepairClosed) {
			if (int error = _originals.compare(received)) return error;
		} else if (int error = NativeStandardSnapshot::compareAliases(_sources, received)) return error;
		return verifySourceFlags();
	}

	// A retained alias keeps the open description alive, but F_SETFL can
	// still change shared state after Confirm. Sample outside Process and
	// credential locks. This cannot establish native table quiescence.
	int verifySourceFlags() const noexcept {
		for (size_t i = 0; i < _sources.size(); ++i) {
			const int source = _sources[i].fd();
			// On first issue the Process has not yet classified _standards.
			// The immutable Admit receipt already binds the ordinary flags.
			const auto& admitted = _supervisor->slots()[i];
			if (_mode == Mode::PreserveExisting && bool(admitted.present) != (source >= 0)) return -ESTALE;
			if (source < 0) continue;
			const int expected = _mode == Mode::RepairClosed ?
				_repairs[i].statusFlags : static_cast<int>(admitted.statusFlags);
			if (int error = NativeStandardSnapshot::verifyFlags(source, expected)) return error;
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
				auto expected = _standards->slots()[index];
				expected.native.statusFlags = _repairs[index].statusFlags;
				if (!Filesystem::ExecStandardDescriptors::sameSlot(expected, slot)) return false;
				continue;
			}
			if (!Filesystem::ExecStandardDescriptors::sameNative(_repairs[index], slot.native) ||
				slot.kind != Filesystem::ExecStandardDescriptors::Kind::NativeNull ||
				!Filesystem::ExecStandardDescriptors::sameOwner(slot.nativeNull, _nullDevice) ||
				slot.access != (NativePipe::readAccess | NativePipe::writeAccess) || slot.serial || slot.object ||
				slot.description || slot.directoryDescription || slot.lease || slot.nativePipe) return false;
		}
		return true;
	}

	// Issue only from the classified admission and its original startup
	// resources. A supervisor sample cannot supply missing guest provenance.
	int repairStatus(const Filesystem::ExecStandardDescriptors& bound,
		const std::shared_ptr<const NativeNull>& startupNull) const noexcept {
		if (int error = authorityStatus(true, startupNull)) return error;
		if (int error = status()) return error;
		return _standards->inheritsFrom(bound, *_supervisor) ? 0 : -ESTALE;
	}
	int issueRepair(const Filesystem::ExecStandardDescriptors& bound,
		const std::shared_ptr<const NativeNull>& startupNull, std::array<FD, 3>& output) const noexcept {
		if (int error = repairStatus(bound, startupNull)) return error;
		return duplicateSources(output);
	}

	int duplicate(std::array<FD, 3>& output) const noexcept {
		if (_mode != Mode::PreserveExisting) return -EPERM;
		return duplicateSources(output);
	}

private:
	// Run outside native Process/task locks. A later duplication failure leaves
	// every output untouched and retires all partial references locally.
	int duplicateSources(std::array<FD, 3>& output) const noexcept {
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
		// Keep all output private until the inherited set and the new
		// endpoints have both passed their last pre-issue flag checks.
		if (_mode == Mode::RepairClosed) {
			if (int error = _originals.verifyFlags()) return error;
		}
		if (int error = verifySourceFlags()) return error;
		output = std::move(candidate);
		return 0;
	}
};
}

#endif
