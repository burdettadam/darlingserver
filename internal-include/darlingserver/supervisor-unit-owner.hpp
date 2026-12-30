// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-pidfd.hpp>
#include <darlingserver/native-private-fd.hpp>
#include <darlingserver/process-lifetime.hpp>
#include <systemd/sd-id128.h>
#include <systemd/sd-login.h>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <sys/syscall.h>
#include <unistd.h>

namespace DarlingServer {
// One PID 1 job, selected by the host. The manager may publish MainPID
// before applying User=/Group=. Pin that lifetime during the start job
// and require the final ordinary identity when the unit reports ready.
// No service observation substitutes for direct-child enrollment.
class SupervisorUnitOwner final {
	FD process;
	pid_t pid = -1;
	sd_id128_t invocation{};
public:
	SupervisorUnitOwner() = default;
	SupervisorUnitOwner(const SupervisorUnitOwner&) = delete;
	SupervisorUnitOwner& operator=(const SupervisorUnitOwner&) = delete;

	// Read the invocation and confirm the expected pending job only
	// after opening the pidfd. Retain nothing on a failed observation.
	template<class Observe>
	int pin(uint32_t main, Observe observe) {
		if (process.fd() >= 0) return -EBUSY;
		if (main <= 1 || main > INT_MAX) return -EINVAL;
		FD candidate(static_cast<int>(syscall(SYS_pidfd_open, main, 0)));
		if (candidate.fd() < 0) return -errno;
		return pinOwned(main, std::move(candidate), observe);
	}

	// Socket activation hands the manager's connection to a worker. The
	// kernel-supplied message pidfd pins that sender without a PID reopen.
	template<class Observe>
	int pinOwned(uint32_t main, FD candidate, Observe observe) {
		if (process.fd() >= 0) return -EBUSY;
		if (main <= 1 || main > INT_MAX) return -EINVAL;
		if (int error = moveAboveStdio(candidate)) return error;
		sd_id128_t current{};
		if (!observe(current) || sd_id128_is_null(current)) return -ESTALE;
		int child;
		if (int error = NativePidfd::query(candidate.fd(), child, 1)) return error;
		if (child != static_cast<int>(main)) return -ESTALE;
		if (int error = processLifetimeStatus(candidate.fd())) return error;
		process = std::move(candidate);
		pid = child;
		invocation = current;
		return 0;
	}

	int ready(const char* unit, uint32_t main, sd_id128_t current, uid_t uid, gid_t gid) const {
		if (process.fd() < 0) return -ENODATA;
		if (!unit || !*unit) return -EINVAL;
		if (main != static_cast<uint32_t>(pid) || !sd_id128_equal(invocation, current)) return -ESTALE;
		char* observed = nullptr;
		const int result = sd_pidfd_get_unit(process.fd(), &observed);
		if (result < 0) return result;
		std::unique_ptr<char, decltype(&std::free)> name(observed, std::free);
		if (!name || strcmp(name.get(), unit)) return -ESTALE;
		NativePidfd::Info info{};
		int child;
		if (int error = NativePidfd::readInfo(process.fd(),
				NativePidfd::pidMask | NativePidfd::credsMask, info)) return error;
		if (int error = NativePidfd::processId(info, child, 1)) return error;
		if (int error = NativePidfd::checkOrdinaryIds(info, pid, uid, gid)) return error;
		return processLifetimeStatus(process.fd());
	}

	// A completed stop job alone does not retire an observed process.
	bool drained() const {
		if (process.fd() < 0) return true;
		pollfd end{process.fd(), POLLIN, 0};
		int result;
		do { result = poll(&end, 1, 0); } while (result < 0 && errno == EINTR);
		return result == 1 && (end.revents & POLLIN);
	}
};
}
