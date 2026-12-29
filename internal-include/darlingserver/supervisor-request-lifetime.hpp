// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-work.hpp>
#include <darlingserver/supervisor-channel.hpp>
#include <memory>

namespace DarlingServer::SupervisorTransport {

// Cancellation evidence only. Neither a live connection nor a live peer
// establishes request authorship, installation ownership or authorization.
class RequestLifetime {
	struct Pins {
		FD channel, peer;
		Pins(FD socket, FD process) : channel(std::move(socket)), peer(std::move(process)) {}
	};
	std::shared_ptr<const Pins> pins;
public:
	int retain(int channel, const ucred& expected) {
		if (pins) return -EBUSY;
		FD socket(fcntl(channel, F_DUPFD_CLOEXEC, 3));
		if (socket.fd() < 0) return -errno;
		FD process;
		if (int error = pinExpectedChannelPeer(socket.fd(), expected, process)) return error;
		if (int error = channelShutdownStatus(socket.fd())) return error;
		if (int error = processLifetimeStatus(process.fd())) return error;
		try {
			pins = std::make_shared<Pins>(std::move(socket), std::move(process));
		} catch (const std::bad_alloc&) {
			return -ENOMEM;
		}
		return 0;
	}

	int channel() const noexcept { return pins ? pins->channel.fd() : -1; }
	int process() const noexcept { return pins ? pins->peer.fd() : -1; }

	int status() const noexcept {
		if (!pins) return -ENODATA;
		if (int error = channelShutdownStatus(channel())) return error;
		return processLifetimeStatus(process());
	}

	// Copies of the context must survive the original callback and descriptor
	// reuse. Only poll the retained handles at synchronous work checkpoints.
	NativeWorkContext context() const {
		return NativeWorkContext([held = *this]() noexcept { return held.status() != 0; });
	}
};
}
