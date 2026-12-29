// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-work.hpp>
#include <darlingserver/native-pidfd.hpp>
#include <darlingserver/supervisor-channel.hpp>
#include <atomic>
#include <memory>

namespace DarlingServer::SupervisorTransport {

// A lifetime pin alone is cancellation evidence. Neither a connection nor a live peer
// establishes request authorship, installation ownership or authorization.
class RequestLifetime {
public:
	enum class Check { LifetimeOnly, OrdinaryIds };
private:
	struct Pins {
		FD channel, peer;
		ucred expected;
		Check check;
		const NativeWorkContext::Clock::time_point retained = NativeWorkContext::Clock::now();
		mutable std::atomic_flag consumed = ATOMIC_FLAG_INIT;

		Pins(FD socket, FD process, ucred sender, Check mode)
			: channel(std::move(socket)), peer(std::move(process)), expected(sender), check(mode) {}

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
		try {
			auto candidate = std::make_shared<Pins>(std::move(socket), std::move(process), expected, check);
			if (int error = candidate->status()) return error;
			pins = std::move(candidate);
		} catch (const std::bad_alloc&) {
			return -ENOMEM;
		}
		return 0;
	}

	NativeWorkContext::Clock::time_point retainedAt() const noexcept {
		return pins ? pins->retained : NativeWorkContext::Clock::time_point{};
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

	// One dedicated connector per request. Match the message author to the
	// live ordinary peer, including after receiving the packet. A marker
	// conveys intent only, never a command, an image, credentials or a grant.
	static constexpr char startMarker = 'S';
	// Negative replies only. Neither marker authorizes launch or a retry.
	static constexpr char startDenied = 'D';
	static constexpr char startChallenge = 'C';
	int receiveOrdinaryMarker(char expected) const {
		if (!pins) return -ENODATA;
		if (pins->check != Check::OrdinaryIds) return -EPERM;
		if (int error = pins->status()) return error;
		if (pins->consumed.test_and_set()) return -EALREADY;
		char marker = 0;
		std::array<FD, 1> none;
		const int result = receiveSupervisorPacketN(channel(), pins->expected, &marker, sizeof(marker), 0, none);
		// Only a non-consuming read may be retried on this retained request.
		if (result == -EAGAIN || result == -EINTR) pins->consumed.clear();
		if (result) return result;
		if (marker != expected) return -EPROTO;
		return pins->status();
	}

	// Copies of the context must survive the original callback and descriptor
	// reuse. Only inspect the retained handles at synchronous work checkpoints.
	NativeWorkContext context(const NativeWorkContext& parent = {}) const {
		return parent.withCancellation([held = *this]() noexcept { return held.status() != 0; });
	}
};
}
