// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/external-supervisor.hpp>
#include <darlingserver/supervisor-endpoint.hpp>
#include <darlingserver/supervisor-policy.hpp>
#include <darlingserver/supervisor-transport.hpp>
#include <darlingserver/supervisor-request-watch.hpp>

namespace DarlingServer::SupervisorEvent {
// One ordinary request at a time, independent of the enrollment listener.
// This stage owns no launch resources and cannot authorize an initial image.
class StartWatch final {
	using Request = SupervisorTransport::RequestLifetime;
	ExternalSupervisor::LaunchAuthority& owner;
	SupervisorPolicy::Reply reply{nullptr, sd_bus_message_unref};
	RequestWatch watch;
	bool dispatched = false;
	const SupervisorPolicy::Interaction interaction;
	bool interactive() const { return interaction == SupervisorPolicy::Interaction::UserRequested; }
	FD listener;
	sd_event_source *incoming = nullptr;
	sd_bus* bus = nullptr;
	sd_bus_slot* pending = nullptr;
	ExternalSupervisor::LaunchAuthority::StartIntent intent;
	const StartupComposefsSelection* const selected;

	void finish() {
		watch.reset();
		const bool cancelCheck = interactive() && pending && bus &&
			(!reply || sd_bus_message_get_errno(reply.get()));
		pending = sd_bus_slot_unref(pending);
		reply.reset();
		if (cancelCheck) {
			// A local timeout can leave the agent waiting. Retire the reply
			// slot first, then bound the cancellation round trip on the
			// same dedicated connection. Closing it is the final fallback.
			if (sd_bus_set_method_call_timeout(bus, 100000) >= 0)
				(void)sd_bus_call_method(bus, "org.freedesktop.PolicyKit1",
					"/org/freedesktop/PolicyKit1/Authority", "org.freedesktop.PolicyKit1.Authority",
					"CancelCheckAuthorization", nullptr, nullptr, "s", SupervisorPolicy::cancellationId);
		}
		if (bus) {
			sd_bus_detach_event(bus);
			bus = sd_bus_close_unref(bus);
		}
		intent.discard();
	}

	static void cancel(void* data) {
		static_cast<StartWatch*>(data)->finish();
	}

	// Only the owning event driver may consume a reply, after checking
	// for service shutdown. Recheck the same live connector and deadline
	// before publishing a refusal or moving the intent into the launch owner.
	friend class ListenerWatch;
	bool prepare(ExternalSupervisor::LaunchAuthority& launch) {
		if (!reply) return false;
		auto* message = reply.get();
		int allowed = 0, challenge = 0;
		bool prepared = false;
		if (&launch == &owner && watch.received() && !sd_bus_message_get_errno(message) &&
				sd_bus_message_has_signature(message, "(bba{ss})") > 0 &&
				sd_bus_message_enter_container(message, 'r', "bba{ss}") > 0 &&
				sd_bus_message_read(message, "bb", &allowed, &challenge) > 0 &&
				sd_bus_message_skip(message, "a{ss}") > 0 &&
				sd_bus_message_exit_container(message) >= 0 &&
				watch.live(selected->launcherUid, selected->launcherGid)) {
			if (!allowed) {
				const char refusal = challenge ? Request::startChallenge : Request::startDenied;
				(void)send(intent.request().channel(), &refusal, 1, MSG_DONTWAIT | MSG_NOSIGNAL);
			} else if (!challenge) {
				auto origin = intent.request().retainedAt();
				if (interactive()) {
					// Authentication can take longer than enrollment. Only
					// this live, affirmative reply starts the dispatch budget.
					origin = NativeWorkContext::Clock::now();
					intent.deadline = origin + SupervisorTransport::timeout;
				}
				prepared = intent.beginAuthorized(origin + SupervisorPolicy::window) == 0;
			}
		}
		finish();
		return prepared;
	}

	static int receive(const Request& request, void* data) {
		auto& self = *static_cast<StartWatch*>(data);
		const auto marker = self.interactive() ? Request::interactiveStart : Request::startMarker;
		if (int result = self.intent.receiveMarker(request, NativeWorkContext::Clock::time_point::max(), marker))
			return result;
		if (!self.watch.live(self.selected->launcherUid, self.selected->launcherGid) ||
				sd_bus_open_system(&self.bus) < 0 ||
				sd_bus_attach_event(self.bus, sd_event_source_get_event(self.incoming), 0) < 0 ||
				SupervisorPolicy::submit(self.bus, self.intent.request(), *self.selected,
					"io.github.burdettadam.darling.start", SupervisorPolicy::receive, &self.reply, &self.pending,
					self.interaction, self.intent.installedCommand()) < 0)
			return -EIO;
		return self.interactive() ? self.watch.awaitAuthentication(SupervisorPolicy::authenticationWindow) : 0;
	}

	static int acceptOne(sd_event_source* source, int fd, uint32_t events, void* data) {
		auto& self = *static_cast<StartWatch*>(data);
		auto* loop = sd_event_source_get_event(source);
		if (events & (EPOLLERR | EPOLLHUP)) return sd_event_exit(loop, 1);
		FD client;
		int result = SupervisorEndpoint::acceptReady(fd, client);
		if (result == -EAGAIN || result == -EINTR || result == -ECONNABORTED) return 0;
		if (result) return sd_event_exit(loop, 1);
		if (self.dispatched || self.watch.active()) return 0;
		Request request;
		ucred peer{};
		if (readChannelPeer(client.fd(), peer) || !self.selected->matchesLauncher(peer.uid, peer.gid) ||
				request.retain(client.fd(), peer, Request::Check::OrdinaryIds)) return 0;
		if (self.watch.attach(loop, request, SupervisorPolicy::window, receive, cancel, &self) < 0)
			self.finish();
		return 0;
	}
public:
	// The event loop can run while a driver waits for its direct child.
	// Refuse overlapping starts until that driver has collected the result.
	class DispatchScope final {
		StartWatch* held = nullptr;
	public:
		explicit DispatchScope(StartWatch& start) {
			if (!start.incoming || start.dispatched || start.watch.active() || !start.selected) return;
			start.dispatched = true;
			held = &start;
		}
		DispatchScope(const DispatchScope&) = delete;
		DispatchScope& operator=(const DispatchScope&) = delete;
		~DispatchScope() { if (held) held->dispatched = false; }
		explicit operator bool() const { return held != nullptr; }
	};
	bool probe();
	explicit StartWatch(ExternalSupervisor::LaunchAuthority& owner,
			SupervisorPolicy::Interaction mode = SupervisorPolicy::Interaction::None)
		: owner(owner), interaction(mode), intent(owner), selected(intent.selection()) {}
	StartWatch(const StartWatch&) = delete;
	StartWatch& operator=(const StartWatch&) = delete;
	~StartWatch() {
		sd_event_source_disable_unref(incoming);
		finish();
	}

	int attach(sd_event* loop, gid_t group) {
		if (incoming) return -EBUSY;
		if (!selected) return -ENODATA;
		FD directory;
		if (int error = SupervisorEndpoint::runtimeDirectory(directory)) return error;
		if (int error = SupervisorEndpoint::listenAt(directory.fd(), group, listener,
				SupervisorEndpoint::Purpose::Start)) return error;
		return sd_event_add_io(loop, &incoming, listener.fd(), EPOLLIN, acceptOne, this);
	}
};
}
