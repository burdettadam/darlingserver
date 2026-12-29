// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/external-supervisor.hpp>
#include <systemd/sd-event.h>
#include <sys/wait.h>

namespace DarlingServer::SupervisorEvent {
// The owner must outlive the event loop. Never accept registration or
// receive rights through the unsolicited connection handler.
inline int watchListener(sd_event* event, ExternalSupervisor::LaunchAuthority& owner) {
	return sd_event_add_io(event, nullptr, owner.listener(), EPOLLIN,
		[](sd_event_source* source, int listener, uint32_t events, void* userdata) {
			auto& launch = *static_cast<ExternalSupervisor::LaunchAuthority*>(userdata);
			int result = events & (EPOLLERR | EPOLLHUP) ? -EPIPE : launch.rejectUnregistered(listener);
			if (!result || result == -EAGAIN || result == -EINTR) return 0;
			return sd_event_exit(sd_event_source_get_event(source), 1);
		}, &owner);
}

// Block SIGCHLD in the owning event thread before attaching. On success
// sd-event reaps the caller after the callback, including an already exited
// child. On failure the launch owner remains responsible for reaping.
inline int watchCaller(sd_event* event, const ExternalSupervisor::LaunchAuthority& owner,
		sd_event_source*& source, sd_event_child_handler_t handler, void* userdata) {
	if (source) return -EBUSY;
	if (!event || !handler) return -EINVAL;
	FD pin;
	if (int error = owner.copyCallerLifetime(pin)) return error;
	sd_event_source* child = nullptr;
	int result = sd_event_add_child_pidfd(event, &child, pin.fd(), WEXITED, handler, userdata);
	if (result < 0) return result;
	result = sd_event_source_set_child_pidfd_own(child, 1);
	if (result < 0) {
		sd_event_source_unref(child);
		return result;
	}
	pin.extract();
	source = child;
	return 0;
}

// For createCaller, arm the same event source before release. The event
// loop owner keeps the source on success and remains its sole dispatcher.
struct CallerWatch final : ExternalSupervisor::LaunchAuthority::CallerWatch {
	sd_event* event;
	sd_event_source*& source;
	sd_event_child_handler_t handler;
	void* userdata;

	CallerWatch(sd_event* loop, sd_event_source*& output, sd_event_child_handler_t callback, void* data)
		: event(loop), source(output), handler(callback), userdata(data) {}

	int attach(const ExternalSupervisor::LaunchAuthority& owner) noexcept override {
		return watchCaller(event, owner, source, handler, userdata);
	}
	void rollback() noexcept override {
		source = sd_event_source_disable_unref(source);
	}
};
}
