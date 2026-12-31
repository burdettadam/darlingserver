// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-work.hpp>
#include <darlingserver/supervisor-channel.hpp>
#include <darlingserver/supervisor-standard-protocol.hpp>
#include <darlingserver/supervisor-issued-standards.hpp>

namespace DarlingServer::SupervisorTransport {
inline constexpr auto timeout = std::chrono::seconds(15);

struct PolicyWatches {
	int revision, scope;
};

// Borrowed for this wait only. Service must be nonblocking and leave the
// watched descriptors and their queued transport data owned by the caller.
struct WaitActivity {
	int (*service)(void*) = nullptr;
	void* context = nullptr;
};

inline NativeWorkOutcome waitCapture(const NativeWorkContext& context, int channel,
	int lifetimeDescriptor, int supervisorLifetime, short events, int callerLifetime = -1,
	int pairedChannel = -1, int writerLifetime = -1, PolicyWatches policy = {-1, -1},
	WaitActivity activity = {}) {
	bool rechecking = false;
	int activityStatus = 0;
	for (;;) {
		if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
		// A paired socket is watched for shutdown only. Data queued for a
		// different phase must neither wake this wait nor be consumed here.
		const short requested = pairedChannel < 0 ? events : events | POLLRDHUP;
		struct pollfd pending[]{{channel, requested, 0}, {lifetimeDescriptor, POLLIN | POLLHUP, 0},
			{supervisorLifetime, POLLIN | POLLHUP, 0}, {callerLifetime, POLLIN | POLLHUP, 0},
			{pairedChannel, POLLRDHUP, 0}, {writerLifetime, POLLIN | POLLHUP, 0},
			{policy.revision, POLLIN, 0}, {policy.scope, POLLIN, 0}};
		// poll ignores negative descriptors for absent launch participants.
		const int ready = poll(pending, sizeof(pending) / sizeof(*pending),
			rechecking ? 0 : context.pollTimeoutMilliseconds());
		if (ready < 0) { if (errno == EINTR) continue; return {-errno}; }
		if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
		// Never consume either watch. Invalidation wins even when the
		// publication message was already queued in the same poll cycle.
		if (pending[6].revents || pending[7].revents) return {-ESTALE};
		if (pending[1].revents || pending[3].revents || pending[5].revents) return {-ESRCH};
		if (pending[2].revents || pending[4].revents) return {-EPIPE};
		if ((pairedChannel >= 0 || activity.service) &&
			(pending[0].revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL)))
			return {-EPIPE};
		// Service once per slice, even when idle. A callback can queue a
		// revocation or wake the channel. Resample before publishing either
		// result and keep the original deadline across interrupted polls.
		if (activity.service && !rechecking) {
			activityStatus = activity.service(activity.context);
			rechecking = true;
			continue;
		}
		if (activityStatus < 0) return {activityStatus};
		rechecking = false;
		if (pending[0].revents & events) return {};
		if (pending[0].revents) return {-EPIPE};
	}
}

// Keep the kernel peer separate from the rights carried by a reply.
// Publish all three together only after final lifetime checks.
struct Reply {
	FD peer;
	FD first, second;
	std::array<FD, 3> streams{};
};
enum class ReplyKind { ExistingProtocol, IndependentMemoryPair, IssuedStandards, StartupStandards, TerminalCredentials };
inline NativeWorkOutcome exchange(const NativeWorkContext& context,
	int channel, const struct ucred& supervisor,
	const void* request, size_t requestSize, void* response, size_t responseSize,
	unsigned expectedDescriptors, int lifetimeDescriptor, Reply& output, bool& exchangeStarted,
	ReplyKind kind = ReplyKind::ExistingProtocol, const int* issued = nullptr, unsigned issuedCount = 0) {
	exchangeStarted = false;
	const bool streams = kind == ReplyKind::StartupStandards;
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
	const bool terminal = kind == ReplyKind::TerminalCredentials;
#else
	constexpr bool terminal = false;
#endif
	if (!request || !response || !requestSize || !responseSize ||
		(terminal && (requestSize != sizeof(SupervisorIssuedStandards::TerminalRequest) ||
			responseSize != sizeof(SupervisorIssuedStandards::CredentialReply) ||
			expectedDescriptors || lifetimeDescriptor < 0)) ||
		(!streams && !terminal && requestSize > SupervisorStandardProtocol::requestSize) ||
		responseSize > SupervisorStandardProtocol::responseSize || (!streams && expectedDescriptors > 2) ||
		(streams && (expectedDescriptors != 3 || lifetimeDescriptor < 0 ||
			(requestSize != SupervisorStandardProtocol::requestSize && requestSize != sizeof(SupervisorStandardProtocol::CommandRequest)) ||
			responseSize != SupervisorStandardProtocol::responseSize)) ||
		(expectedDescriptors == 2 && lifetimeDescriptor < 0) ||
		(!streams && !terminal && kind != ReplyKind::ExistingProtocol && kind != ReplyKind::IndependentMemoryPair && kind != ReplyKind::IssuedStandards) ||
		(kind == ReplyKind::IndependentMemoryPair && expectedDescriptors != 2) ||
		(kind != ReplyKind::IssuedStandards && (issued || issuedCount)) ||
		(kind == ReplyKind::IssuedStandards && (expectedDescriptors || issuedCount > 3 ||
			(issuedCount && !issued) || requestSize != sizeof(SupervisorIssuedStandards::Frame) ||
			responseSize != sizeof(SupervisorIssuedStandards::Frame)))) return {-EINVAL};
	// Descriptor count alone cannot distinguish sockets from memory rights.
	// The new role is selected by the internal capture operation, never IPC.
	const bool enrollment = expectedDescriptors == 2 && kind == ReplyKind::ExistingProtocol;
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	if (int error = prepareChannel(channel, supervisor)) return {error};
	FD peer;
	// An inherited socket can remain writable after its supervisor exits.
	// Watch the kernel peer during both memory and standard-slot exchanges.
	if (int error = pinChannelPeer(channel, peer)) return {error};
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	for (;;) {
		if (auto outcome = waitCapture(context, channel, lifetimeDescriptor, peer.fd(), POLLOUT); !outcome.succeeded())
			return outcome;
		if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
		// Once a send is attempted, any failure is conservatively uncertain.
		// Never retry the higher-level operation on this channel after refusal.
		exchangeStarted = true;
		int error = kind == ReplyKind::IssuedStandards ?
			sendSupervisorPacket3(channel, request, requestSize, issued, issuedCount) :
			sendSupervisorPacket(channel, request, requestSize,
				enrollment ? &lifetimeDescriptor : nullptr, enrollment ? 1 : 0);
		if (error == -EINTR || error == -EAGAIN || error == -EWOULDBLOCK) continue;
		if (error) return {error};
		break;
	}
	Reply received;
	for (;;) {
		if (auto outcome = waitCapture(context, channel, lifetimeDescriptor, peer.fd(), POLLIN); !outcome.succeeded())
			return outcome;
		if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
		int error = streams ?
			receiveSupervisorPacket3(channel, supervisor, response, responseSize, 3, received.streams) :
			receiveSupervisorPacket(channel, supervisor, response, responseSize,
				expectedDescriptors, received.first, received.second);
		if (error == -EINTR || error == -EAGAIN || error == -EWOULDBLOCK) continue;
		if (error) return {error};
		break;
	}
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	if (enrollment) {
		if (int error = prepareChannelPair(received.first.fd(), received.second.fd(), supervisor, channel)) return {error};
	}
	if (lifetimeDescriptor >= 0) {
		if (int error = processLifetimeStatus(lifetimeDescriptor)) return {error};
	}
	if (int error = supervisorStatus(peer.fd())) return {error};
	received.peer = std::move(peer);
	output = std::move(received);
	return {};
}
}
