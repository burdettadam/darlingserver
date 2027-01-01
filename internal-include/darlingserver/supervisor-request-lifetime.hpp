// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-work.hpp>
#include <darlingserver/native-pidfd.hpp>
#include <darlingserver/supervisor-channel.hpp>
#include <darlingserver/supervisor-standard-protocol.hpp>
#include <atomic>
#include <memory>
#include <string_view>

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
		enum class Marker { Waiting, Consumed, Accepted };
		mutable std::atomic<Marker> marker{Marker::Waiting};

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
			if (int error = live()) return error;
			// Once the sole marker is accepted, extra input cancels the
			// request even while synchronous launch work owns the event loop.
			if (marker.load() != Marker::Accepted) return 0;
			pollfd input{channel.fd(), POLLIN | POLLRDHUP, 0};
			int ready;
			do { ready = poll(&input, 1, 0); } while (ready < 0 && errno == EINTR);
			if (ready < 0) return -errno;
			return ready ? -EPROTO : 0;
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

	// Compare retained ownership, never recycled descriptor or PID numbers.
	bool sameRequest(const RequestLifetime& other) const noexcept { return pins && pins == other.pins; }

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

	bool acceptedOrdinary(uid_t uid, gid_t gid) const noexcept {
		return pins && pins->marker.load() == Pins::Marker::Accepted && !checkOrdinary(uid, gid);
	}

	// One dedicated connector per request. Match the message author to the
	// live ordinary peer, including after receiving the packet. A marker
	// conveys intent only, never a command, an image, credentials or a grant.
	static constexpr char startMarker = 'S';
	// Explicit user action on a separate connection. Never retry a
	// challenge automatically or carry an authorization across requests.
	static constexpr char interactiveStart = 'I';
	static constexpr auto authenticationWindow = std::chrono::seconds(60);
	// Negative replies only. Neither marker authorizes launch or a retry.
	static constexpr char startDenied = 'D';
	static constexpr char startChallenge = 'C';
	// Direct enrollment remains bounded by the original transport timeout.
	static constexpr char enrollmentPending = 'E';
	// A pending ordinary probe extends the wait, never the policy window.
	// Its completion conveys no guest session or authority to run a command.
	static constexpr char workerPending = 'W';
	static constexpr char workerReady = 'O';
	static constexpr auto workerBudget = std::chrono::seconds(180);
	// A command request names the already selected ordinary image. Never
	// interpret client data as a path to open, arguments or a grant.
	// A distinct request opcode makes mixed versions fail before execution.
	// The former 'X' request understood only a one-byte zero-exit reply.
	using CommandResult = std::array<uint8_t, 2>;
	static constexpr uint8_t commandExited = 'E';
	struct SelectedCommand {
		std::array<char, SupervisorStandardProtocol::requestSize> bytes{};
		size_t size = 0;
		bool encode(std::string_view path) {
			if (path.empty() || path.front() != '/' || path.size() >= bytes.size() ||
					path.find('\0') != path.npos) return false;
			bytes[0] = 'V';
			std::memcpy(bytes.data() + 1, path.data(), path.size());
			size = path.size() + 1;
			return true;
		}
	};
	int receiveOrdinaryMarker(char expected, const char* selected = nullptr) const {
		if (!pins) return -ENODATA;
		if (pins->check != Check::OrdinaryIds) return -EPERM;
		SelectedCommand command;
		if (selected && (expected != interactiveStart || !command.encode(selected))) return -EINVAL;
		if (int error = pins->status()) return error;
		auto waiting = Pins::Marker::Waiting;
		if (!pins->marker.compare_exchange_strong(waiting, Pins::Marker::Consumed)) return -EALREADY;
		decltype(command.bytes) packet{};
		const size_t size = selected ? command.size : 1;
		std::array<FD, 1> none;
		const int result = receiveSupervisorPacketN(channel(), pins->expected, packet.data(), size, 0, none);
		// Only a non-consuming read may be retried on this retained request.
		if (result == -EAGAIN || result == -EINTR) pins->marker.store(Pins::Marker::Waiting);
		if (result) return result;
		if (std::memcmp(packet.data(), selected ? command.bytes.data() : &expected, size)) return -EPROTO;
		pins->marker.store(Pins::Marker::Accepted);
		return pins->status();
	}

	// Copies of the context must survive the original callback and descriptor
	// reuse. Only inspect the retained handles at synchronous work checkpoints.
	NativeWorkContext context(const NativeWorkContext& parent = {}) const {
		return parent.withCancellation([held = *this]() noexcept { return held.status() != 0; });
	}
};
}
