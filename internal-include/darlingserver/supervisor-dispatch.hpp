// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/supervisor-start.hpp>
#include <darlingserver/supervisor-unit-owner.hpp>
#include <string_view>

namespace DarlingServer::SupervisorService {
// One socket-activated ordinary probe. A connected descriptor, not a
// unit name or numeric PID, owns cancellation. Never enroll this worker.
class OrdinaryActivation {
protected:
	using Request = SupervisorTransport::RequestLifetime;
	using Clock = NativeWorkContext::Clock;
	using Text = std::unique_ptr<char, decltype(&free)>;
	static constexpr char manager[] = "org.freedesktop.systemd1";
	static constexpr char interface[] = "org.freedesktop.systemd1.Unit";
	sd_event* loop;
	const StartupComposefsSelection& selection;
	Request request;
	SupervisorEvent::RequestWatch watch;
	FD connection;
	SupervisorUnitOwner owner;
	ucred sender{};
	Text unit{nullptr, free}, path{nullptr, free};
	std::unique_ptr<sd_bus, decltype(&sd_bus_close_unref)> bus{nullptr, sd_bus_close_unref};
	bool cancelled = false;

	bool live() const {
		int code;
		return !cancelled && sd_event_get_exit_code(loop, &code) == -ENODATA &&
			watch.live(selection.launcherUid, selection.launcherGid);
	}

	bool quiet() const {
		pollfd fd{connection.fd(), POLLIN | POLLRDHUP, 0};
		return poll(&fd, 1, 0) == 0;
	}

	bool waitPacket(Clock::time_point deadline) {
		bool readable = false;
		sd_event_source* source = nullptr;
		auto onInput = [](sd_event_source*, int, uint32_t events, void* context) {
			*static_cast<bool*>(context) = events == EPOLLIN;
			return 0;
		};
		if (sd_event_add_io(loop, &source, connection.fd(), EPOLLIN | EPOLLRDHUP,
				onInput, &readable) < 0) return false;
		std::unique_ptr<sd_event_source, decltype(&sd_event_source_disable_unref)> input(
			source, sd_event_source_disable_unref);
		while (live()) {
			const auto left = std::chrono::duration_cast<std::chrono::microseconds>(deadline - Clock::now());
			if (left.count() <= 0 || SupervisorTransport::channelShutdownStatus(connection.fd())) return false;
			if (readable) return true;
			if (sd_event_run(loop, left.count()) <= 0) break;
		}
		return false;
	}

public:
	static bool observeMain(sd_bus* client, const char* object, pid_t expected, sd_id128_t& id, bool active) {
		uint32_t main = 0;
		if (sd_bus_get_property_trivial(client, manager, object,
				"org.freedesktop.systemd1.Service", "MainPID", nullptr, 'u', &main) < 0 ||
				main != static_cast<uint32_t>(expected)) return false;
		sd_bus_message* raw = nullptr;
		if (sd_bus_get_property(client, manager, object, interface,
				"InvocationID", nullptr, &raw, "ay") < 0) return false;
		std::unique_ptr<sd_bus_message, decltype(&sd_bus_message_unref)> reply(raw, sd_bus_message_unref);
		const void* bytes;
		size_t size;
		if (sd_bus_message_read_array(raw, 'y', &bytes, &size) <= 0 || size != sizeof(id)) return false;
		memcpy(&id, bytes, size);
		char* state = nullptr;
		if (sd_bus_get_property_string(client, manager, object, interface,
				"ActiveState", nullptr, &state) < 0) return false;
		Text value(state, free);
		return value && !strcmp(state, active ? "active" : "activating");
	}

protected:
	bool observe(sd_id128_t& id, bool active) {
		return observeMain(bus.get(), path.get(), sender.pid, id, active);
	}

	bool identify() {
#if defined(SCM_PIDFD) && defined(SO_PASSPIDFD)
		// SO_PEERCRED on this side names PID 1. Match the actual message
		// author's kernel pin to PID 1's independent service record.
		sender.uid = selection.launcherUid;
		sender.gid = selection.launcherGid;
		iovec payload{&sender.pid, sizeof(sender.pid)};
		alignas(cmsghdr) char data[CMSG_SPACE(sizeof(ucred)) + CMSG_SPACE(sizeof(int))]{};
		msghdr packet{};
		packet.msg_iov = &payload;
		packet.msg_iovlen = 1;
		packet.msg_control = data;
		packet.msg_controllen = sizeof(data);
		ssize_t count = recvmsg(connection.fd(), &packet, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
		FD pin;
		std::array<FD, 1> none;
		if (count < 0 || decodeSupervisorPacketN(packet, count, sizeof(sender.pid), 0,
				sender, none, &pin)) return false;
		const int disabled = 0;
		if (setsockopt(connection.fd(), SOL_SOCKET, SO_PASSPIDFD, &disabled, sizeof(disabled))) return false;
		char* name = nullptr;
		if (sd_pidfd_get_unit(pin.fd(), &name) < 0) return false;
		unit.reset(name);
		if (!name || std::string_view(name).find("darling-ordinary@") != 0) return false;
		char* object = nullptr;
		if (sd_bus_path_encode("/org/freedesktop/systemd1/unit", name, &object) < 0) return false;
		path.reset(object);
		sd_bus* client = nullptr;
		if (sd_bus_new(&client) < 0) return false;
		bus.reset(client);
		if (sd_bus_set_address(client, "unix:path=/run/systemd/private") < 0 ||
				sd_bus_set_method_call_timeout(client, 500000) < 0 || sd_bus_start(client) < 0) return false;
		sd_id128_t original{};
		return !owner.pinOwned(sender.pid, std::move(pin), [&](sd_id128_t& id) {
			if (!observe(id, false)) return false;
			original = id;
			return true;
		}) && !owner.ready(name, sender.pid, original, sender.uid, sender.gid);
#else
		return false;
#endif
	}

	OrdinaryActivation(sd_event* event, const StartupComposefsSelection& selected)
		: loop(event), selection(selected) {}

	// Bind a stopped ordinary CLI to this invocation and requester across
	// the manager's startup checks. The worker supplies neither the PID
	// nor the pin. An observation cannot enroll the CLI or issue credentials.
	bool stoppedCaller(const std::vector<gid_t>& groups, FD& retained, bool active) {
		auto pending = [&] {
			return live() && quiet() && Clock::now() < request.retainedAt() + SupervisorPolicy::window;
		};
		if (!unit || !bus || !path || active != bool(retained) || !pending()) return false;
		sd_id128_t current{};
		FD pin;
		int pid;
		if (!observe(current, active) ||
				owner.pinChild(unit.get(), sender.pid, current, sender.uid, sender.gid, pin,
					[&](sd_id128_t& fresh) { return observe(fresh, active); }) ||
				NativePidfd::query(pin.fd(), pid, sender.pid) ||
				(active && ExecNativeObservers::matchProcessPins(retained.fd(), pin.fd(), pid)) ||
				SupervisorUnitOwner::checkStoppedChild(pin.fd(), pid, sender.pid,
					sender.uid, sender.gid, groups) || !pending()) return false;
		if (!active) retained = std::move(pin);
		return true;
	}

	bool connectWorker(ExternalSupervisor::LaunchAuthority& launch) {
		if (launch.initialSelection() != &selection || launch.observePrepared(request)) return false;
		auto cancel = [](void* data) { static_cast<OrdinaryActivation*>(data)->cancelled = true; };
		if (watch.follow(loop, request, selection.launcherUid, selection.launcherGid,
				Request::workerBudget, cancel, this) < 0) return false;
		FD directory(open("/run", O_DIRECTORY | O_PATH | O_CLOEXEC | O_NOFOLLOW));
		struct stat info{};
		if (directory.fd() < 0 || fstat(directory.fd(), &info) || info.st_uid || (info.st_mode & 0022))
			return false;
		FD node(openat(directory.fd(), "darling-ordinary.sock", O_PATH | O_NOFOLLOW | O_CLOEXEC));
		const auto limit = request.retainedAt() + SupervisorPolicy::window;
		if (node.fd() < 0 || fstat(node.fd(), &info) || !S_ISSOCK(info.st_mode) ||
				info.st_uid || info.st_gid || (info.st_mode & 07777) != 0600 ||
				!live() || Clock::now() >= limit ||
				SupervisorEndpoint::connectPinned(node.fd(), connection, true)) return false;
		ucred peer{};
		return !readChannelPeer(connection.fd(), peer) && peer.pid == 1 && !peer.uid && !peer.gid &&
			live() && Clock::now() < limit;
	}
};

class Dispatch final : private OrdinaryActivation {
public:
	using OrdinaryActivation::observeMain;
	Dispatch(sd_event* event, const StartupComposefsSelection& selected)
		: OrdinaryActivation(event, selected) {}

	bool run(ExternalSupervisor::LaunchAuthority& launch) {
		if (!connectWorker(launch)) return false;
		const auto limit = request.retainedAt() + SupervisorPolicy::window;
		if (sendSupervisorPacket(request.channel(), &Request::workerPending, 1, nullptr, 0)) return false;
		// Transfer cancellation to the retained request, release the unused
		// protected launch resources, and keep the original policy deadline.
		if (launch.withdrawPrepared() || !waitPacket(limit) || !identify() || !live() || !quiet() ||
				Clock::now() >= limit || sendSupervisorPacket(connection.fd(), "G", 1, nullptr, 0)) return false;
		char ready;
		std::array<FD, 2> reported;
		sd_id128_t current{};
		return waitPacket(request.retainedAt() + Request::workerBudget) &&
			!receiveSupervisorPacketN(connection.fd(), sender, &ready, 1, 2, reported) &&
			ready == 'R' && observe(current, true) &&
			!owner.readyChain(unit.get(), sender.pid, current, sender.uid, sender.gid, reported,
				[&](sd_id128_t& id) { return observe(id, true); }) &&
			live() && quiet() &&
			!sendSupervisorPacket(request.channel(), &Request::workerReady, 1, nullptr, 0);
	}
};
}

namespace DarlingServer::SupervisorEvent {
inline bool StartWatch::probe() {
	// Dispatch only on the loop and authority that received the request.
	DispatchScope scope(*this);
	if (!scope) return false;
	auto* loop = sd_event_source_get_event(incoming);
	if (!loop) return false;
	return SupervisorService::Dispatch(loop, *selected).run(owner);
}
}
