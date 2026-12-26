// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/utility.hpp>
#include <darlingserver/exec-activation.hpp>
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/native-standard-snapshot.hpp>
#include <array>
#include <cstdint>
#include <memory>
#include <sys/syscall.h>

namespace DarlingServer {
// Server-owned observation of the actual replacement process. Only the
// three standard slots are sampled. A sample proves neither observer
// retirement nor exclusive ownership of the native descriptor table.
class ExecSupervisor final {
	const std::shared_ptr<FD> _process;
	const uint64_t _identity, _attempt;
	NativeStandardSnapshot _original;

	ExecSupervisor(std::shared_ptr<FD> process, uint64_t identity, uint64_t attempt):
		_process(std::move(process)), _identity(identity), _attempt(attempt) {}

	int sample(NativeStandardSnapshot& snapshot) const noexcept {
#if defined(SYS_pidfd_getfd)
		if (int error = ExecNativeObservers::inspect(_process->fd())) return error;
		for (unsigned i = 0; i < snapshot.slots.size(); ++i) {
			int fd;
			do { fd = syscall(SYS_pidfd_getfd, _process->fd(), i, 0); } while (fd < 0 && errno == EINTR);
			if (fd < 0) {
				if (errno == EBADF) continue; // closed at this observation
				return -errno;
			}
			if (int error = snapshot.record(i, FD(fd))) return error;
		}
		return ExecNativeObservers::inspect(_process->fd());
#else
		(void)snapshot;
		return -EOPNOTSUPP;
#endif
	}
public:
	ExecActivation::Gate gate;

	static int capture(const std::shared_ptr<FD>& process, uint64_t identity, uint64_t attempt,
		std::shared_ptr<const ExecSupervisor>& output) {
		if (output) return -EBUSY;
		if (!identity || !attempt) return -EINVAL;
		if (!process || process->fd() < 0) return -ESRCH;
		try {
			auto result = std::shared_ptr<ExecSupervisor>(new ExecSupervisor(process, identity, attempt));
			if (int error = result->sample(result->_original)) return error;
			output = std::move(result);
			return 0;
		} catch (const std::bad_alloc&) { return -ENOMEM; }
	}

	bool matches(const std::shared_ptr<FD>& process, uint64_t identity, uint64_t attempt) const noexcept {
		return _identity == identity && _attempt == attempt && process == _process &&
			!process.owner_before(_process) && !_process.owner_before(process) &&
			processLifetimeStatus(_process->fd()) == 0;
	}

	// Recheck access after the loader's protection step and before any
	// private rights are issued. Never fall back to the RPC slot labels
	// when the supervisor lacks permission to inspect the protected child.
	int beforeIssue(const std::array<FD,3>& received) const noexcept {
		NativeStandardSnapshot current;
		if (int error = sample(current)) return error;
		if (int error = _original.compare(current)) return error;
		return _original.compare(received);
	}

	// Reopen only through the same pidfd. Equal device and inode numbers
	// cannot identify an open description. A repaired slot must additionally
	// match the alias retained by the independently authorized plan.
	template<class Plan>
	int verify(const ExecActivation& activation, const std::shared_ptr<const Plan>& plan) const noexcept {
		if (!activation.owns(gate)) return -ESTALE;
		NativeStandardSnapshot current;
		if (int error = sample(current)) return error;
		if (plan) return plan->verifyHandoff(_original.slots, _original.flags, current.slots);
		return _original.compare(current);
	}
};
}
