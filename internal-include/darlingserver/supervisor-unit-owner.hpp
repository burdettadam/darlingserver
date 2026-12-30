// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/native-pidfd.hpp>
#include <darlingserver/native-process-identity.hpp>
#include <array>
#include <darlingserver/native-startup-children.hpp>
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

	static int member(const char* unit, int pin, pid_t parent, pid_t child, uid_t uid, gid_t gid) {
		char* observed = nullptr;
		const int result = sd_pidfd_get_unit(pin, &observed);
		if (result < 0) return result;
		std::unique_ptr<char, decltype(&std::free)> name(observed, std::free);
		if (!name || strcmp(name.get(), unit)) return -ESTALE;
		if (int error = NativePidfd::checkDirectIdentity(pin, parent, child, uid, gid)) return error;
		return processLifetimeStatus(pin);
	}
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
		return member(unit, process.fd(), 1, pid, uid, gid);
	}

	// Pin the sole child of the single-threaded owner. The manager's
	// invocation and the selected account must still match at completion.
	// A pidfd proves a lifetime, never image continuity or enrollment.
	template<class Observe>
	int pinChild(const char* unit, uint32_t main, sd_id128_t current, uid_t uid, gid_t gid,
			FD& output, Observe observe) const {
		if (output) return -EBUSY;
		if (int error = ready(unit, main, current, uid, gid)) return error;
		FD pin;
		pid_t child, again;
		if (int error = NativeProc::openChild(pid, child, pin)) return error;
		if (int error = member(unit, pin.fd(), pid, child, uid, gid)) return error;
		if (int error = NativeProc::readChildren(pid, again)) return error;
		if (again != child || !observe(current)) return -ESTALE;
		if (int error = ready(unit, main, current, uid, gid)) return error;
		if (int error = member(unit, pin.fd(), pid, child, uid, gid)) return error;
		output = std::move(pin);
		return 0;
	}

	// Check a single stopped CLI against the independently pinned owner.
	// This is a snapshot, not a substitute for the exec observer's generation,
	// executable and namespace checks or for restricted observer exclusion.
	static int checkStoppedChild(int pin, pid_t child, pid_t parent, uid_t uid, gid_t gid,
			const std::vector<gid_t>& groups) try {
		if (int error = NativePidfd::checkDirectIdentity(pin, parent, child, uid, gid)) return error;
		FD task;
		if (int error = NativeProc::openTask(child, AT_FDCWD, task)) return error;
		std::unique_ptr<char[]> buffer(new char[NativeProcessIdentity::statusCapacity]);
		std::string_view record, state;
		if (int error = NativeProc::readRecord("status", buffer.get(),
				NativeProcessIdentity::statusCapacity, record, task.fd())) return error;
		int pid, tgid, ppid, tracer, threads, nnp;
		if (ExecNativeObservers::fieldText(record, "State:", state) ||
				ExecNativeObservers::field(record, "Pid:", pid) ||
				ExecNativeObservers::field(record, "Tgid:", tgid) ||
				ExecNativeObservers::field(record, "PPid:", ppid) ||
				ExecNativeObservers::field(record, "TracerPid:", tracer) ||
				ExecNativeObservers::field(record, "Threads:", threads) ||
				ExecNativeObservers::field(record, "NoNewPrivs:", nnp)) return -EPROTO;
		if (pid != child || tgid != child || ppid != parent) return -ESTALE;
		if (state.substr(0, 2) != "t " || tracer != parent || threads != 1 || nnp != 1) return -EPERM;
		if (int error = NativeProcessIdentity::credentials(record, uid, gid, groups)) return error;
		if (int error = NativePidfd::checkDirectIdentity(pin, parent, child, uid, gid)) return error;
		return processLifetimeStatus(pin);
	} catch (const std::bad_alloc&) { return -ENOMEM; }

	// Ordinary readiness only. Observe both descendants independently
	// from the worker's report. No image or enrollment authority follows.
	template<class Observe>
	int readyChain(const char* unit, uint32_t main, sd_id128_t current, uid_t uid, gid_t gid,
			const std::array<FD, 2>& reported, Observe observe) const {
		FD cliPin, serverPin;
		pid_t cli, server;
		if (int error = pinChild(unit, main, current, uid, gid, cliPin, observe)) return error;
		if (int error = NativePidfd::query(cliPin.fd(), cli, pid)) return error;
		if (int error = NativeProc::openChild(cli, server, serverPin)) return error;
		if (int error = member(unit, serverPin.fd(), cli, server, uid, gid)) return error;
		// Worker descriptors are comparisons only. Never discover the
		// process tree or select a cancellation target from them.
		if (int error = ExecNativeObservers::matchProcessPins(cliPin.fd(), reported[0].fd(), cli)) return error;
		if (int error = ExecNativeObservers::matchProcessPins(serverPin.fd(), reported[1].fd(), server)) return error;
		pid_t child;
		if (int error = NativeProc::readChildren(cli, child)) return error;
		if (child != server) return -ESTALE;
		if (int error = NativeProc::readChildren(pid, child)) return error;
		if (child != cli || !observe(current)) return -ESTALE;
		if (int error = ready(unit, main, current, uid, gid)) return error;
		if (int error = member(unit, cliPin.fd(), pid, cli, uid, gid)) return error;
		return member(unit, serverPin.fd(), cli, server, uid, gid);
	}

	// Borrow the original manager-verified handle. Do not reopen MainPID.
	int processPin() const noexcept { return process.fd(); }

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
