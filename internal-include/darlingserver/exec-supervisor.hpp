// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/utility.hpp>
#include <darlingserver/exec-activation.hpp>
#include <darlingserver/native-null.hpp>
#ifdef DSERVER_QUALIFY_HELD_STREAMS
#include <darlingserver/native-pipe.hpp>
#include <darlingserver/exec-standard-descriptors.hpp>
#endif
#include <darlingserver/native-standard-inspection.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/exec-startup.h>
#include <array>
#include <cstdint>
#include <memory>

namespace DarlingServer {
// Server-owned observation of the actual replacement process. Only the
// three standard slots are sampled. A sample proves neither observer
// retirement nor exclusive ownership of the native descriptor table.
class ExecSupervisor final {
	const std::shared_ptr<FD> _process;
	// The server-namespace PID recorded at registration, never the guest PID.
	const pid_t _nativeProcess;
	const uint64_t _identity, _attempt;
	NativeStandardSnapshot _original;
	const std::shared_ptr<ReplacementImageMemoryCapture> _escrow;
	// The monitor may use a lifetime pipe instead of the exec pidfd.
	const std::shared_ptr<FD> _lifetime;

	ExecSupervisor(std::shared_ptr<FD> process, pid_t nativeProcess, uint64_t identity, uint64_t attempt,
		std::shared_ptr<ReplacementImageMemoryCapture> escrow = {}, std::shared_ptr<FD> lifetime = {}):
		_process(std::move(process)), _nativeProcess(nativeProcess), _identity(identity), _attempt(attempt),
		_escrow(std::move(escrow)), _lifetime(std::move(lifetime)), gate(bool(_escrow)) {}

	friend class Process;
	// Reserve an identity, not a descriptor observation. Only the service
	// holding the native generation can inspect this child's live table.
	static int bindEscrow(const std::shared_ptr<FD>& process, pid_t nativeProcess, uint64_t identity,
		uint64_t attempt, const std::shared_ptr<ReplacementImageMemoryCapture>& escrow, const std::shared_ptr<FD>& lifetime,
		std::shared_ptr<const ExecSupervisor>& output) {
		if (output) return -EBUSY;
		if (!process || nativeProcess <= 0 || !identity || !attempt) return -EINVAL;
		if (!escrow || !escrow->standardPlanEscrowEnabled() || !escrow->standardObservationEnabled() ||
			!escrow->standardDispositionEnabled()) return -EOPNOTSUPP;
		if (!lifetime || processLifetimeStatus(lifetime->fd())) return -ESRCH;
		int pid;
		if (int error = ExecNativeObservers::lifetimePid(process->fd(), pid)) return error;
		if (pid != nativeProcess) return -ESTALE;
		try {
			output.reset(new ExecSupervisor(process, nativeProcess, identity, attempt, escrow, lifetime));
			return 0;
		} catch (const std::bad_alloc&) { return -ENOMEM; }
	}

public:
	ExecActivation::Gate gate;

	static int capture(const std::shared_ptr<FD>& process, pid_t nativeProcess, uint64_t identity, uint64_t attempt,
		std::shared_ptr<const ExecSupervisor>& output) {
		if (output) return -EBUSY;
		if (nativeProcess <= 0 || !identity || !attempt) return -EINVAL;
		if (!process || process->fd() < 0) return -ESRCH;
		try {
			auto result = std::shared_ptr<ExecSupervisor>(new ExecSupervisor(process, nativeProcess, identity, attempt));
			if (int error = NativeStandardInspection::sample(process->fd(), result->_original, nativeProcess)) return error;
			output = std::move(result);
			return 0;
		} catch (const std::bad_alloc&) { return -ENOMEM; }
	}

	bool matches(const std::shared_ptr<FD>& process, uint64_t identity, uint64_t attempt) const noexcept {
		return _identity == identity && _attempt == attempt && process == _process &&
			!process.owner_before(_process) && !_process.owner_before(process) &&
			processLifetimeStatus(_process->fd()) == 0;
	}

	bool matchesEscrow(const ReplacementImageMemoryCapture& capture,
		const SupervisorStandardProtocol::Binding& binding, const std::shared_ptr<FD>& lifetime) const noexcept {
		return _escrow.get() == &capture && binding.nativeProcess == _nativeProcess &&
			binding.imageSequence == _attempt && matches(_process, binding.processIdentity, binding.attempt) &&
			lifetime && _lifetime == lifetime && !_lifetime.owner_before(lifetime) &&
			!lifetime.owner_before(_lifetime) && !processLifetimeStatus(lifetime->fd());
	}

	// The detached profile must have a complete service issue and a held
	// sample of the pinned startup device. ExecStandardPlan independently
	// checks Bind ownership, alias topology and private replacement rights.
	int beforeEscrowIssue(const ReplacementImageMemoryCapture& capture,
		const SupervisorStandardProtocol::Binding& binding, const std::shared_ptr<FD>& lifetime,
		const std::shared_ptr<const RetainedImageMemory>& image,
		const std::shared_ptr<const SupervisorStandardObservation>& observation,
		const std::array<FD, 3>& received, const std::shared_ptr<const NativeNull>& startupNull = {}
#ifdef DSERVER_QUALIFY_HELD_STREAMS
		, const Filesystem::ExecStandardDescriptors* bound = nullptr
#endif
		) const noexcept {
		if (!matchesEscrow(capture, binding, lifetime) || !observation ||
			binding.phase != dserver_exec_startup_admit || !observation->matches(_escrow, image, binding)) return -ESTALE;
		if (!observation->hasStartupSources()) return -ESTALE;
#ifdef DSERVER_QUALIFY_HELD_STREAMS
		// The held pipe fixture requires three different original startup
		// grants. A fresh FIFO or an inherited null slot cannot substitute.
		using Descriptors = Filesystem::ExecStandardDescriptors;
		if (!startupNull || !bound || !bound->captured()) return -ESTALE;
		Descriptors::Observation originals{};
		for (size_t i = 0; i < received.size(); ++i) {
			const auto& slot = bound->slots()[i];
			const auto& native = slot.native;
			if (slot.kind != Descriptors::Kind::NativePipe || !slot.nativePipe || !slot.serial ||
					!native.open || native.descriptorFlags || !S_ISFIFO(native.mode) ||
					native.statusFlags != (i ? O_WRONLY : O_RDONLY) || received[i].fd() < 3 ||
					slot.access != (i ? NativePipe::writeAccess : NativePipe::readAccess) ||
					!slot.nativePipe->matches(native.device, native.inode)) return -ESTALE;
			for (size_t j = 0; j < i; ++j)
				if (slot.nativePipe->matches(originals.slots[j].device, originals.slots[j].inode)) return -ESTALE;
			originals.slots[i] = native;
		}
		return Descriptors::matchesSupervisor(originals, observation->slots()) ? 0 : -ESTALE;
#else
		if (observation->slots() == SupervisorStandardProtocol::Slots{}) {
			for (const auto& slot : received) if (slot.fd() >= 0) return -ESTALE;
			return 0;
		}
		if (!startupNull) return -ESTALE;
		for (size_t i = 0; i < received.size(); ++i) {
			const auto& slot = observation->slots()[i];
			if (!slot.present || slot.descriptorFlags || received[i].fd() < 3 ||
				!startupNull->matches(slot.device, slot.inode, slot.mode, slot.specialDevice, slot.statusFlags))
				return -EOPNOTSUPP;
			if (int error = startupNull->verifyIssuedFlags(slot.statusFlags)) return error;
		}
		return 0;
#endif
	}

	// Recheck access after the loader's protection step and before any
	// private rights are issued. Never fall back to the RPC slot labels
	// when the supervisor lacks permission to inspect the protected child.
	int beforeIssue(const std::array<FD,3>& received) const noexcept {
		if (_escrow) return -EOPNOTSUPP;
		NativeStandardSnapshot current;
		if (int error = NativeStandardInspection::sample(_process->fd(), current, _nativeProcess)) return error;
		if (int error = _original.compare(current)) return error;
		return _original.compare(received);
	}

	// Reopen only through the same pidfd. Equal device and inode numbers
	// cannot identify an open description. A repaired slot must additionally
	// match the alias retained by the independently authorized plan.
	template<class Plan>
	int verify(const ExecActivation& activation, const std::shared_ptr<const Plan>& plan) const noexcept {
		if (!activation.owns(gate)) return -ESTALE;
		if (_escrow) return -EOPNOTSUPP;
		NativeStandardSnapshot current;
		if (int error = NativeStandardInspection::sample(_process->fd(), current, _nativeProcess)) return error;
		if (plan) return plan->verifyHandoff(_original, current);
		return _original.compare(current);
	}
};
}
