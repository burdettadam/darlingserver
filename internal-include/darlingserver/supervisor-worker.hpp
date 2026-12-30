// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-child-gate.hpp>
#include <darlingserver/startup-readiness.hpp>
#include <darlingserver/supervisor-record.hpp>
#include <darlingserver/supervisor-packet.hpp>
#include <systemd/sd-daemon.h>
#include <sys/prctl.h>
#include <sys/un.h>
#include <cstddef>
#include <cstdlib>
#include <string>

namespace DarlingServer::SupervisorWorker {
inline bool exited(pid_t child, int pin) {
	siginfo_t status{};
	int result;
	do { result = waitid(P_PIDFD, pin, &status, WEXITED); } while (result < 0 && errno == EINTR);
	return !result && status.si_pid == child && status.si_code == CLD_EXITED && !status.si_status;
}

// An interrupted wait must not restart the startup or shutdown budget.
inline int waitForEvent(pollfd* events, nfds_t count, int timeoutMs) {
	const auto start = NativeChild::milliseconds();
	if (start < 0) return -1;
	for (;;) {
		const auto now = NativeChild::milliseconds();
		if (now < start || now - start >= timeoutMs) return -1;
		int result = poll(events, count, timeoutMs - (now - start));
		if (result >= 0 || errno != EINTR) return result;
	}
}

// The manager accepts readiness only from its main process. Give the
// foreground CLI its own Linux autobound address, never the manager's.
struct Readiness {
	NativeChild::OrdinaryServer server;
	FD socket;
	char address[sizeof("NOTIFY_SOCKET=@") + sizeof(sockaddr_un::sun_path)] = "NOTIFY_SOCKET=@";

	bool open() {
		socket = FD(::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
		sockaddr_un local{};
		local.sun_family = AF_UNIX;
		constexpr size_t offset = offsetof(sockaddr_un, sun_path);
		socklen_t size = sizeof(local);
		if (socket.fd() < 0 || enableStartupCredentials(socket.fd()) ||
			bind(socket.fd(), reinterpret_cast<sockaddr*>(&local), offset) ||
			getsockname(socket.fd(), reinterpret_cast<sockaddr*>(&local), &size) ||
			size <= offset + 1 || size > sizeof(local) || local.sun_path[0]) return false;
		memcpy(address + sizeof("NOTIFY_SOCKET=@") - 1, local.sun_path + 1, size - offset - 1);
		return true;
	}

	bool publish(pid_t child, FD& lifetime, int executable, int serverImage, int loader, int control) {
		pollfd wait[] = {{socket.fd(), POLLIN, 0}, {lifetime.fd(), POLLIN, 0},
			{control, POLLIN | POLLRDHUP, 0}};
		const int count = waitForEvent(wait, 3, 150000);
		auto matches = [&] {
			return !NativeChild::verifyOrdinaryImage(child, lifetime, executable, getuid(), getgid()) &&
				!server.verify(child, serverImage, getuid(), getgid()) &&
				!server.verifyRuntime(loader, getuid(), getgid()) &&
				!NativeChild::verifyDirect(child, lifetime);
		};
		if (count != 1 || wait[0].revents != POLLIN ||
			receiveStartupMessage(socket.fd(), {child, getuid(), getgid()}, "READY=1") ||
			!matches()) return false;
		socket = {};
		if (control < 0) return sd_notify(1, "READY=1") > 0;
		if (sd_notify(0, "READY=1") <= 0 || sd_notify_barrier(1, 2000000) <= 0) return false;
		if (!matches()) return false;
		// Report only the lifetimes checked on both sides of the barrier.
		const int pins[] = {lifetime.fd(), server.pin()};
		return !sendSupervisorPacket(control, "R", 1, pins, 2);
	}

	// Keep the verified pidfds for this invocation. A stopped server can
	// no longer relay init loss to the CLI. Let normal shutdown propagate
	// the server status, then retire only our own child if it is stuck.
	int supervise(pid_t child, int lifetime, int control) const {
		pollfd wait[] = {{control, POLLIN | POLLRDHUP, 0}, {lifetime, POLLIN, 0},
			{server.pin(), POLLIN, 0}, {server.initPin(), POLLIN, 0}};
		int count;
		do { count = poll(wait, 4, -1); } while (count < 0 && errno == EINTR);
		if (count > 0 && !wait[0].revents && !wait[1].revents) {
			// The descendant pins stay readable once terminal. Watch only
			// the CLI and its control connection during the drain.
			count = waitForEvent(wait, 2, 5000);
		}
		if (count > 0 && (wait[1].revents & POLLIN)) return exited(child, lifetime) ? 0 : 7;
		NativeChild::killAndReap(child, lifetime);
		return count > 0 && (wait[0].revents & (POLLRDHUP | POLLHUP)) ? 0 : 7;
	}
};

// PID 1 supplies the ordinary account and private state directory. Neither
// identifies a policy subject or authorizes access to protected resources.
inline bool ordinaryState(std::string& directory) {
	return getppid() == 1 && SupervisorRecord::ordinaryState(directory);
}

// Only the native entry point selects a fixed foreground program. There is
// no request parser, credential channel or protected-mode fallback here.
template<class Check>
int run(char* const arguments[], Check check, int control = -1) {
	std::string state;
	if (!ordinaryState(state)) return 1;
	FD executable;
	struct stat cli{};
	if (SupervisorRecord::pinCaller(executable, cli) || (cli.st_mode & (S_ISUID | S_ISGID))) return 2;
	FD server;
	struct stat image{};
	if (SupervisorRecord::pinServer(server, image) || (image.st_mode & (S_ISUID | S_ISGID))) return 2;
	FD loader;
	struct stat mldr{};
	if (SupervisorRecord::pinInstalledLoader(loader, mldr)) return 2;
	Readiness readiness;
	if (!readiness.open()) return 3;
	std::string home = "HOME=" + state, prefix = "DPREFIX=" + state + "/prefix";
	char nonroot[] = "DARLING_NONROOT=1", path[] = "PATH=/usr/bin:/bin";
	char* env[] = {home.data(), nonroot, prefix.data(), path, readiness.address, nullptr};
	NativeChild::Gate gate;
	FD lifetime;
	const auto child = gate.create(lifetime);
	if (child < 0) return 4;
	if (!child) {
		gate.awaitRelease();
		execveat(executable.fd(), "", arguments, env, AT_EMPTY_PATH);
		_exit(126);
	}
	int error = NativeChild::verifyDirect(child, lifetime);
	if (!error && !check(child, lifetime)) error = -EPROTO;
	if (!error) error = gate.release([&] {
		pollfd stop{control, POLLIN | POLLRDHUP, 0};
		if (control >= 0 && poll(&stop, 1, 0) != 0) return -ECANCELED;
		return NativeChild::verifyDirect(child, lifetime);
	});
	if (!error && readiness.publish(child, lifetime, executable.fd(), server.fd(), loader.fd(), control))
		return readiness.supervise(child, lifetime.fd(), control);
	gate.close();
	NativeChild::killAndReap(child, lifetime.fd());
	return error ? 5 : 6;
}
}
