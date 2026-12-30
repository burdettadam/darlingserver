// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/supervisor-worker.hpp>
#include <darlingserver/supervisor-channel.hpp>
#include <systemd/sd-login.h>
#include <memory>

using namespace DarlingServer;

namespace {
// PID 1 passes a single accepted connection with close-on-exec set.
// No command, path, identity or rights are accepted over this socket.
bool activate(int fd) {
	ucred peer{};
	FD supervisor;
	if (sd_is_socket_unix(fd, SOCK_SEQPACKET, 0, nullptr, 0) <= 0 ||
			readChannelPeer(fd, peer) || peer.pid <= 1 || peer.uid || peer.gid ||
			SupervisorTransport::pinExpectedChannelPeer(fd, peer, supervisor) ||
			SupervisorTransport::prepareChannel(fd, peer)) return false;
	char* unit = nullptr;
	if (sd_pidfd_get_unit(supervisor.fd(), &unit) < 0) return false;
	std::unique_ptr<char, decltype(&free)> name(unit, free);
	if (!name || strcmp(unit, "darling-exec-supervisor.service")) return false;
	const pid_t pid = getpid();
	if (sendSupervisorPacket(fd, &pid, sizeof(pid), nullptr, 0)) return false;
	pollfd pending[] = {{fd, POLLIN | POLLRDHUP, 0}, {supervisor.fd(), POLLIN, 0}};
	char command;
	std::array<FD, 1> none;
	return poll(pending, 2, 4000) == 1 && pending[0].revents == POLLIN &&
		!receiveSupervisorPacketN(fd, peer, &command, 1, 0, none) && command == 'G' &&
		!processLifetimeStatus(supervisor.fd());
}
}

int main(int argc, char** argv) {
	const bool activated = argc == 2 && !strcmp(argv[1], "--activated");
	if (!activated && argc != 1) return 1;
	if (sd_listen_fds(1) != (activated ? 1 : 0)) return 1;
	FD connection;
	if (activated) {
		connection = FD(SD_LISTEN_FDS_START);
		if (!activate(connection.fd())) return 8;
	}
	char name[] = "darling", mode[] = "--foreground", separator[] = "--", probe[] = "/usr/bin/true";
	char* arguments[] = {name, mode, separator, probe, nullptr};
	return SupervisorWorker::run(arguments, [](pid_t, FD&) { return true; }, connection.fd());
}
