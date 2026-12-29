// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/external-supervisor.hpp>
#include <darlingserver/supervisor-endpoint.hpp>
#include <darlingserver/supervisor-policy.hpp>
#include <systemd/sd-event.h>

namespace DarlingServer::SupervisorEvent {
// One ordinary request at a time, independent of the enrollment listener.
// This stage owns no launch resources and cannot authorize an initial image.
class StartWatch final {
	using Request = SupervisorTransport::RequestLifetime;
	using Clock = NativeWorkContext::Clock;
	FD listener;
	sd_event_source *incoming = nullptr, *channel = nullptr, *process = nullptr, *timer = nullptr;
	sd_bus* bus = nullptr;
	sd_bus_slot* pending = nullptr;
	Request request;
	ExternalSupervisor::LaunchAuthority::StartIntent intent;
	const StartupComposefsSelection* const selected;

	int finish() {
		timer = sd_event_source_disable_unref(timer);
		process = sd_event_source_disable_unref(process);
		channel = sd_event_source_disable_unref(channel);
		pending = sd_bus_slot_unref(pending);
		if (bus) {
			sd_bus_detach_event(bus);
			bus = sd_bus_close_unref(bus);
		}
		intent.discard();
		request = {};
		return 0;
	}

	static int expired(sd_event_source*, uint64_t, void* data) {
		return static_cast<StartWatch*>(data)->finish();
	}

	static int answer(sd_bus_message* message, void* data, sd_bus_error*) {
		auto& self = *static_cast<StartWatch*>(data);
		int allowed = 1, challenge = 0;
		// Silence on transport errors, unexpected replies and even affirmative
		// answers. Only an explicit refusal can currently be reported.
		if (!sd_bus_message_get_errno(message) &&
				sd_bus_message_has_signature(message, "(bba{ss})") > 0 &&
				sd_bus_message_enter_container(message, 'r', "bba{ss}") > 0 &&
				sd_bus_message_read(message, "bb", &allowed, &challenge) > 0 &&
				sd_bus_message_skip(message, "a{ss}") > 0 &&
				sd_bus_message_exit_container(message) >= 0 && !allowed &&
				!self.request.checkOrdinary(self.selected->launcherUid, self.selected->launcherGid) &&
				Clock::now() < self.request.retainedAt() + SupervisorPolicy::window) {
			const char refusal = challenge ? Request::startChallenge : Request::startDenied;
			(void)send(self.request.channel(), &refusal, 1, MSG_DONTWAIT | MSG_NOSIGNAL);
		}
		self.finish();
		return 1;
	}

	static int ready(sd_event_source* source, int fd, uint32_t events, void* data) {
		auto& self = *static_cast<StartWatch*>(data);
		if (fd != self.request.channel() || (events & (EPOLLRDHUP | EPOLLHUP | EPOLLERR)) ||
				self.pending) return self.finish();
		int result = self.intent.receive(self.request);
		if (result == -EAGAIN || result == -EINTR) return 0;
		if (result || sd_bus_open_system(&self.bus) < 0 ||
				sd_bus_attach_event(self.bus, sd_event_source_get_event(source), 0) < 0 ||
				SupervisorPolicy::submit(self.bus, self.intent.request(), *self.selected,
					"io.github.burdettadam.darling.start", answer, &self, &self.pending) < 0)
			return self.finish();
		return 0;
	}

	static int acceptOne(sd_event_source* source, int fd, uint32_t events, void* data) {
		auto& self = *static_cast<StartWatch*>(data);
		auto* loop = sd_event_source_get_event(source);
		if (events & (EPOLLERR | EPOLLHUP)) return sd_event_exit(loop, 1);
		FD client;
		int result = SupervisorEndpoint::acceptReady(fd, client);
		if (result == -EAGAIN || result == -EINTR || result == -ECONNABORTED) return 0;
		if (result) return sd_event_exit(loop, 1);
		if (self.channel) return 0;
		ucred peer{};
		if (readChannelPeer(client.fd(), peer) || !self.selected->matchesLauncher(peer.uid, peer.gid) ||
				self.request.retain(client.fd(), peer, Request::Check::OrdinaryIds)) return 0;
		const auto left = std::chrono::duration_cast<std::chrono::microseconds>(
			self.request.retainedAt() + SupervisorPolicy::window - Clock::now()).count();
		if (left <= 0 || sd_event_add_time_relative(loop, &self.timer, CLOCK_MONOTONIC,
				left, 1000, expired, &self) < 0 ||
				sd_event_add_io(loop, &self.process, self.request.process(), EPOLLIN, ready, &self) < 0 ||
				sd_event_add_io(loop, &self.channel, self.request.channel(),
					EPOLLIN | EPOLLRDHUP, ready, &self) < 0) return self.finish();
		return 0;
	}
public:
	explicit StartWatch(ExternalSupervisor::LaunchAuthority& owner)
		: intent(owner), selected(intent.selection()) {}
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
