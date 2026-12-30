// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/supervisor-request-lifetime.hpp>
#include <systemd/sd-event.h>
#include <poll.h>

namespace DarlingServer::SupervisorEvent {
// One marker per retained ordinary peer. The owner consumes the packet
// and decides what it means. This watch only bounds the request lifetime.
class RequestWatch final {
	using Request = SupervisorTransport::RequestLifetime;
	using Clock = NativeWorkContext::Clock;
	using Receive = int (*)(const Request&, void*);
	using Cancel = void (*)(void*);
	Request peer;
	sd_event_source *channel = nullptr, *process = nullptr, *timer = nullptr;
	Clock::time_point deadline{};
	Receive receive = nullptr;
	Cancel cancel = nullptr;
	void* data = nullptr;

	auto remainingUsec() const {
		return std::chrono::ceil<std::chrono::microseconds>(deadline - Clock::now()).count();
	}

	static int expired(sd_event_source* source, uint64_t, void* data) {
		auto& self = *static_cast<RequestWatch*>(data);
		// sd-event may base a relative timer on the previous loop timestamp.
		// A wakeup before the retained deadline must not retire a live caller.
		const auto left = self.remainingUsec();
		if (left > 0 && sd_event_source_set_time_relative(source, left) >= 0 &&
				sd_event_source_set_enabled(source, SD_EVENT_ONESHOT) >= 0) return 0;
		self.cancel(self.data);
		return 0;
	}

	static int ready(sd_event_source*, int fd, uint32_t events, void* data) {
		auto& self = *static_cast<RequestWatch*>(data);
		if (self.receive && fd == self.peer.channel() && events == EPOLLIN &&
				Clock::now() < self.deadline && !self.peer.status()) {
			int result = self.receive(self.peer, self.data);
			if (result == -EAGAIN || result == -EINTR) return 0;
			if (!result) {
				self.receive = nullptr;
				return 0;
			}
		}
		self.cancel(self.data);
		return 0;
	}

public:
	RequestWatch() = default;
	RequestWatch(const RequestWatch&) = delete;
	RequestWatch& operator=(const RequestWatch&) = delete;
	~RequestWatch() { reset(); }

	void reset() {
		timer = sd_event_source_disable_unref(timer);
		process = sd_event_source_disable_unref(process);
		channel = sd_event_source_disable_unref(channel);
		peer = {};
	}

	// The event loop is idle during synchronous capture. Retain the same
	// pins and absolute deadline independently of the event sources.
	NativeWorkContext workContext(const NativeWorkContext& parent) const {
		return peer.context(parent.withDeadline(deadline));
	}

	// Called only from the marker callback after successful policy
	// submission. The existing timer rechecks this absolute deadline.
	int awaitAuthentication(Clock::duration budget) {
		if (!active() || !receive || Clock::now() >= deadline) return -ETIMEDOUT;
		deadline = peer.retainedAt() + budget;
		return 0;
	}

	bool active() const { return channel != nullptr; }
	bool received() const { return active() && !receive; }

	// A bus reply can be dispatched before a queued cancellation event.
	// Check the original pins and reject extra input at publication too.
	int status(uid_t uid, gid_t gid) const {
		if (!peer.acceptedOrdinary(uid, gid)) return -ECANCELED;
		return Clock::now() < deadline ? 0 : -ETIMEDOUT;
	}

	bool live(uid_t uid, gid_t gid) const { return status(uid, gid) == 0; }

	int attach(sd_event* loop, const Request& request, Clock::duration budget,
			Receive readMarker, Cancel retire, void* owner) {
		if (active()) return -EBUSY;
		if (!readMarker) return -EINVAL;
		return install(loop, request, budget, readMarker, retire, owner);
	}

	// Transfer cancellation monitoring after the policy event loop has
	// consumed the sole marker. The job budget still starts at retention.
	int follow(sd_event* loop, const Request& request, uid_t uid, gid_t gid,
			Clock::duration budget, Cancel retire, void* owner) {
		if (active()) return -EBUSY;
		if (!request.acceptedOrdinary(uid, gid)) return -EPERM;
		return install(loop, request, budget, nullptr, retire, owner);
	}

private:
	int install(sd_event* loop, const Request& request, Clock::duration budget,
			Receive readMarker, Cancel retire, void* owner) {
		if (!loop || !retire || request.channel() < 0) return -EINVAL;
		deadline = request.retainedAt() + budget;
		const auto left = remainingUsec();
		if (left <= 0) return -ETIMEDOUT;
		peer = request;
		receive = readMarker;
		cancel = retire;
		data = owner;
		int result = sd_event_add_time_relative(loop, &timer, CLOCK_MONOTONIC, left, 1000, expired, this);
		if (result >= 0) result = sd_event_add_io(loop, &process, peer.process(), EPOLLIN, ready, this);
		if (result >= 0) result = sd_event_add_io(loop, &channel, peer.channel(), EPOLLIN | EPOLLRDHUP, ready, this);
		if (result < 0) reset();
		return result;
	}
};
}
