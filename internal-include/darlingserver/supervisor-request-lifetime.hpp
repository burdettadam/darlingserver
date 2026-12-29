// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-work.hpp>
#include <darlingserver/native-pidfd.hpp>
#include <darlingserver/supervisor-channel.hpp>
#include <memory>

namespace DarlingServer::SupervisorTransport {

// Cancellation evidence only. Neither a live connection nor a live peer
// establishes request authorship, installation ownership or authorization.
class RequestLifetime {
public:
	enum class Check { LifetimeOnly, OrdinaryIds };
private:
	struct Pins {
		FD channel, peer;
		ucred expected;
		Check check;

		int live() const noexcept {
			if (int error = channelShutdownStatus(channel.fd())) return error;
			return processLifetimeStatus(peer.fd());
		}

		int status() const noexcept {
			if (int error = live()) return error;
			if (check == Check::LifetimeOnly) return 0;
			NativePidfd::Info current{};
			if (int error = NativePidfd::readInfo(peer.fd(), NativePidfd::pidMask | NativePidfd::credsMask, current))
				return error;
			if (int error = NativePidfd::checkOrdinaryIds(current, expected.pid, expected.uid, expected.gid))
				return error;
			return live();
		}
	};
	std::shared_ptr<const Pins> pins;
public:
	// Ordinary requester work rechecks the pinned connector's IDs at every
	// checkpoint. LifetimeOnly is for cancellation independent of identity.
	int retain(int channel, const ucred& expected, Check check) {
		if (pins) return -EBUSY;
		FD socket(fcntl(channel, F_DUPFD_CLOEXEC, 3));
		if (socket.fd() < 0) return -errno;
		FD process;
		if (int error = pinExpectedChannelPeer(socket.fd(), expected, process)) return error;
		Pins candidate{std::move(socket), std::move(process), expected, check};
		if (int error = candidate.status()) return error;
		try {
			pins = std::make_shared<Pins>(std::move(candidate));
		} catch (const std::bad_alloc&) {
			return -ENOMEM;
		}
		return 0;
	}

	int channel() const noexcept { return pins ? pins->channel.fd() : -1; }
	int process() const noexcept { return pins ? pins->peer.fd() : -1; }

	int status() const noexcept {
		return pins ? pins->status() : -ENODATA;
	}

	// Compare against independently selected IDs. A lifetime-only pin cannot
	// establish this match. Neither the match nor the channel grants a launch.
	int checkOrdinary(uid_t uid, gid_t gid) const noexcept {
		if (!pins) return -ENODATA;
		if (pins->check != Check::OrdinaryIds ||
			pins->expected.uid != uid || pins->expected.gid != gid) return -EPERM;
		return pins->status();
	}

	// Copies of the context must survive the original callback and descriptor
	// reuse. Only inspect the retained handles at synchronous work checkpoints.
	NativeWorkContext context(const NativeWorkContext& parent = {}) const {
		return parent.withCancellation([held = *this]() noexcept { return held.status() != 0; });
	}
};
}
