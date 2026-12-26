// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-work.hpp>
#include <darlingserver/supervisor-channel.hpp>
#include <darlingserver/supervisor-standard-protocol.hpp>

namespace DarlingServer::SupervisorTransport {
inline constexpr auto timeout = std::chrono::seconds(15);

inline NativeWorkOutcome waitCapture(const NativeWorkContext& context, int channel,
	int lifetimeDescriptor, int supervisorLifetime, short events) {
	for (;;) {
		if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
		struct pollfd pending[]{{channel, events, 0}, {lifetimeDescriptor, POLLIN | POLLHUP, 0},
			{supervisorLifetime, POLLIN | POLLHUP, 0}};
		const int ready = poll(pending, 3, context.pollTimeoutMilliseconds());
		if (ready < 0) { if (errno == EINTR) continue; return {-errno}; }
		if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
		// A slice timeout is a chance to observe retirement. Only the single
		// entry deadline ends the operation, including across interrupted polls.
		if (!ready) continue;
		if (pending[1].revents) return {-ESRCH};
		if (pending[2].revents) return {-EPIPE};
		if (pending[0].revents & events) return {};
		if (pending[0].revents) return {-EPIPE};
	}
}

// Enrollment exchanges the waiting child pidfd for two transport endpoints.
// Memory returns one right. Metadata retains only the kernel peer pidfd.
inline NativeWorkOutcome exchange(const NativeWorkContext& context,
	int channel, const struct ucred& supervisor,
	const void* request, size_t requestSize, void* response, size_t responseSize,
	unsigned expectedDescriptors, int lifetimeDescriptor, FD& output, bool& exchangeStarted,
	FD* replacement = nullptr) {
	exchangeStarted = false;
	if (!request || !response || !requestSize || !responseSize ||
		requestSize > SupervisorStandardProtocol::requestSize ||
		responseSize > SupervisorStandardProtocol::responseSize || expectedDescriptors > 2 ||
		(expectedDescriptors == 2) != bool(replacement) || (replacement && lifetimeDescriptor < 0)) return {-EINVAL};
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	if (int error = prepareChannel(channel, supervisor)) return {error};
	FD peer;
	// An inherited socket can remain writable after its supervisor exits.
	// Watch the kernel peer during both memory and standard-slot exchanges.
	if (int error = pinCaptureSupervisor(channel, peer)) return {error};
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	for (;;) {
		if (auto outcome = waitCapture(context, channel, lifetimeDescriptor, peer.fd(), POLLOUT); !outcome.succeeded())
			return outcome;
		if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
		// Once a send is attempted, any failure is conservatively uncertain.
		// Never retry the higher-level operation on this channel after refusal.
		exchangeStarted = true;
		int error = sendSupervisorPacket(channel, request, requestSize,
			replacement ? &lifetimeDescriptor : nullptr, replacement ? 1 : 0);
		if (error == -EINTR || error == -EAGAIN || error == -EWOULDBLOCK) continue;
		if (error) return {error};
		break;
	}
	FD first, second;
	for (;;) {
		if (auto outcome = waitCapture(context, channel, lifetimeDescriptor, peer.fd(), POLLIN); !outcome.succeeded())
			return outcome;
		if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
		int error = receiveSupervisorPacket(channel, supervisor, response, responseSize,
			expectedDescriptors, first, second);
		if (error == -EINTR || error == -EAGAIN || error == -EWOULDBLOCK) continue;
		if (error) return {error};
		break;
	}
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	if (replacement) {
		if (int error = prepareChannelPair(
			first.fd(), second.fd(), supervisor, channel)) return {error};
		if (int error = processLifetimeStatus(lifetimeDescriptor)) return {error};
		if (int error = processLifetimeStatus(peer.fd())) return {error == -ESRCH ? -EPIPE : error};
		*replacement = std::move(second);
	}
	output = expectedDescriptors ? std::move(first) : std::move(peer);
	return {};
}
}
