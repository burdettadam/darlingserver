// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-work.hpp>
#include <termios.h>
#include <darlingserver/native-pidfd.hpp>
#include <sys/stat.h>
#include <darlingserver/supervisor-channel.hpp>
#include <darlingserver/supervisor-standard-protocol.hpp>
#include <darlingserver/supervisor-issued-standards.hpp>
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
#include <darlingserver/supervisor-fork-protocol.hpp>
#endif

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
enum class ReplyKind { ExistingProtocol, IndependentMemoryPair, IssuedStandards, StartupStandards, TerminalCredentials,
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    TerminalReceiver, CommandTerminal,
#endif
};
inline NativeWorkOutcome exchange(const NativeWorkContext& context,
	int channel, const struct ucred& supervisor,
	const void* request, size_t requestSize, void* response, size_t responseSize,
	unsigned expectedDescriptors, int lifetimeDescriptor, Reply& output, bool& exchangeStarted,
	ReplyKind kind = ReplyKind::ExistingProtocol, const int* issued = nullptr, unsigned issuedCount = 0,
    std::array<FD,2> endpoints = {}) {
	exchangeStarted = false;
	const bool streams = kind == ReplyKind::StartupStandards;
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
	const bool commandTerminal = kind == ReplyKind::CommandTerminal;
    if (commandTerminal && (!request || requestSize!=sizeof(SupervisorForkProtocol::CommandTerminal) ||
            responseSize!=sizeof(SupervisorForkProtocol::CommandTerminal) || expectedDescriptors!=1 ||
            lifetimeDescriptor<3 || issued || issuedCount || endpoints[0] || endpoints[1])) return {-EINVAL};
    if (commandTerminal) {
        SupervisorForkProtocol::CommandTerminal packet{};
        std::memcpy(&packet,request,sizeof(packet));
        if (le32toh(packet.parent.format)!=static_cast<uint32_t>(
                SupervisorForkProtocol::Phase::RequestCommandTerminal)) return {-EPROTO};
    }
    const bool receiver = kind == ReplyKind::TerminalReceiver;
    const int pair[]{endpoints[0].fd(), endpoints[1].fd()};
    if (receiver) {
        if (issued || issuedCount) return {-EINVAL};
        issued = pair;
        issuedCount = 2;
    }
	if (receiver && (!request || requestSize != sizeof(SupervisorForkProtocol::Frame) ||
			responseSize != sizeof(SupervisorForkProtocol::TerminalReceipt) || expectedDescriptors ||
			lifetimeDescriptor < 0 || !issued || issuedCount != 2 ||
			issued[0] < 3 || issued[1] < 3 || issued[0] == issued[1])) return {-EINVAL};
	if (receiver) {
		SupervisorForkProtocol::Frame frame{};
		std::memcpy(&frame, request, sizeof(frame));
		if (le32toh(frame.format) != static_cast<uint32_t>(SupervisorForkProtocol::Phase::TerminalReceiver))
			return {-EPROTO};
	}
#else
	constexpr bool receiver = false;
    constexpr bool commandTerminal = false;
#endif
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
	const bool terminal = kind == ReplyKind::TerminalCredentials;
#else
	constexpr bool terminal = false;
#endif
    if (!receiver && (endpoints[0] || endpoints[1])) return {-EINVAL};
	if (!request || !response || !requestSize || !responseSize ||
		(terminal && (requestSize != sizeof(SupervisorIssuedStandards::TerminalRequest) ||
			responseSize != sizeof(SupervisorIssuedStandards::CredentialReply) ||
			expectedDescriptors || lifetimeDescriptor < 0)) ||
		(!streams && !terminal && !commandTerminal && requestSize > SupervisorStandardProtocol::requestSize) ||
		responseSize > SupervisorStandardProtocol::responseSize || (!streams && expectedDescriptors > 2) ||
		(streams && (expectedDescriptors != 3 || lifetimeDescriptor < 0 ||
			(requestSize != SupervisorStandardProtocol::requestSize && requestSize != sizeof(SupervisorStandardProtocol::CommandRequest)) ||
			responseSize != SupervisorStandardProtocol::responseSize)) ||
		(expectedDescriptors == 2 && lifetimeDescriptor < 0) ||
		(!streams && !terminal && !receiver && !commandTerminal && kind != ReplyKind::ExistingProtocol && kind != ReplyKind::IndependentMemoryPair && kind != ReplyKind::IssuedStandards) ||
		(kind == ReplyKind::IndependentMemoryPair && expectedDescriptors != 2) ||
		(!receiver && kind != ReplyKind::IssuedStandards && (issued || issuedCount)) ||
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
		int error = (receiver || kind == ReplyKind::IssuedStandards) ?
			sendSupervisorPacket3(channel, request, requestSize, issued, issuedCount) :
			sendSupervisorPacket(channel, request, requestSize,
				enrollment ? &lifetimeDescriptor : nullptr, enrollment ? 1 : 0);
		if (error == -EINTR || error == -EAGAIN || error == -EWOULDBLOCK) continue;
		if (error) return {error};
        // The kernel now owns the forwarded copies. Drop our references
        // before waiting for the receipt or returning success to the guest.
        if (receiver) endpoints = {};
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
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
// Neither side transfers rights. The retained parent pin is only a lifetime watch.
inline NativeWorkOutcome confirmRestoration(const NativeWorkContext& budget, int channel,
        const ucred& supervisor, const SupervisorStandardProtocol::Binding& parent,
        uint64_t issuer, uint64_t operation, int parentPin,
        const SupervisorForkProtocol::TerminalNumbers& slots,
        SupervisorForkProtocol::RestorationReceipt& proof, bool& started) {
    using Wire = SupervisorForkProtocol;
    started = false;
    if (parentPin < 3 || !Wire::validNumbers(slots)) return {-EINVAL};
    Wire::Frame request{};
    if (int error = Wire::encode(parent, issuer, operation, Wire::Phase::ConfirmRestoration, request))
        return {error};
    Wire::RestorationReceipt response{};
    Reply reply;
    auto result = exchange(budget, channel, supervisor, &request, sizeof(request),
        &response, sizeof(response), 0, parentPin, reply, started);
    if (!result.succeeded()) return result;
    if (int error = Wire::matchRestoration(response, parent, issuer, operation, slots)) return {error};
    proof = response;
    return {};
}

// The server supplies its existing command-PTY identity pin. A matching
// packet alone cannot publish a descriptor to the registered child.
inline NativeWorkOutcome receiveCommandTerminal(const NativeWorkContext& budget,int channel,
        const ucred& supervisor,const SupervisorStandardProtocol::Binding& parent,
        uint64_t issuer,uint64_t operation,pid_t child,uint64_t identity,int slot,
        int childLifetime,int commandIdentity,FD& output,bool& started) {
    using Wire=SupervisorForkProtocol;
    started=false;
    if (output || childLifetime<3 || commandIdentity<3) return {-EINVAL};
    auto matchedChild=[&]() -> int {
        int actual=-1;
        if (int error=NativePidfd::query(childLifetime,actual)) return error;
        return actual==child ? 0 : -ESTALE;
    };
    if (int error=matchedChild()) return {error};
    const int pinFlags=fcntl(commandIdentity,F_GETFL);
    if (pinFlags<0) return {-errno};
    if (!(pinFlags&O_PATH) || fcntl(commandIdentity,F_GETFD)!=FD_CLOEXEC) return {-EPERM};
    struct stat expected{};
    if (fstat(commandIdentity,&expected)) return {-errno};
    if (!S_ISCHR(expected.st_mode) || !expected.st_nlink) return {-EPERM};
    Wire::CommandTerminal request{},response{};
    if (int error=Wire::encodeCommandTerminal(parent,issuer,operation,child,identity,slot,request))
        return {error};
    request.parent.format=htole32(static_cast<uint32_t>(Wire::Phase::RequestCommandTerminal));
    Reply reply;
    auto result=exchange(budget,channel,supervisor,&request,sizeof(request),&response,sizeof(response),
        1,childLifetime,reply,started,ReplyKind::CommandTerminal);
    if (!result.succeeded()) return result;
    if (int error=Wire::matchCommandTerminal(response,parent,issuer,operation,child,identity,slot))
        return {error};
    const int flags=fcntl(reply.first.fd(),F_GETFL);
    if (flags<0) return {-errno};
    if ((flags&(O_PATH|O_ACCMODE))!=O_RDWR || fcntl(reply.first.fd(),F_GETFD)!=FD_CLOEXEC)
        return {-EPERM};
    struct stat actual{};
    if (fstat(reply.first.fd(),&actual)) return {-errno};
    if (actual.st_dev!=expected.st_dev || actual.st_ino!=expected.st_ino ||
            actual.st_rdev!=expected.st_rdev || actual.st_mode!=expected.st_mode ||
            actual.st_uid!=expected.st_uid || actual.st_gid!=expected.st_gid || !actual.st_nlink)
        return {-ESTALE};
    struct termios attributes{};
    if (tcgetattr(reply.first.fd(),&attributes)) return {-errno};
    if (auto checked=budget.checkpoint(); !checked.succeeded()) return checked;
    if (int error=matchedChild()) return {error};
    output=std::move(reply.first);
    return {};
}

inline NativeWorkOutcome exchangeParentReceiver(const NativeWorkContext& budget, int channel,
        const ucred& supervisor, const SupervisorStandardProtocol::Binding& parent, uint64_t issuer,
        uint64_t operation, int parentPin, FD sender, FD receiver, bool& started) {
    using Wire = SupervisorForkProtocol;
    started = false;
    Wire::Frame request{};
    Wire::TerminalReceipt response{};
    uint64_t cookie{};
    if (int error=socketCookie(receiver.fd(),cookie)) return {error};
    if (!cookie) return {-ESTALE};
    if (int error = Wire::encode(parent, issuer, operation, Wire::Phase::TerminalReceiver, request))
        return {error};
    SupervisorTransport::Reply reply;
    auto result = exchange(budget, channel, supervisor,
        &request, sizeof(request), &response, sizeof(response), 0, parentPin, reply, started,
        SupervisorTransport::ReplyKind::TerminalReceiver, nullptr, 0,
        {std::move(sender),std::move(receiver)});
    if (result.succeeded()) {
        if (int error = Wire::match(response.binding, parent, issuer, operation, Wire::Phase::TerminalDelivered))
            result = {error};
        else if (le64toh(response.receiverCookie)!=cookie) result = {-ESTALE};
    }
    return result;
}
#endif
}
