// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/supervisor-start.hpp>
#include <systemd/sd-event.h>
#include <sys/wait.h>

namespace DarlingServer::SupervisorEvent {
// The single event thread owns this watch. Only LaunchAuthority owns the
// socket. Never accept registration or rights in the unsolicited handler.
class ListenerWatch final {
	ExternalSupervisor::LaunchAuthority& owner;
	sd_event_source* source = nullptr;
	sd_event_source* timer = nullptr;

	// Only the service can supply a destination. A readable socket never
	// creates a launch record or supplies its process pins.
	std::optional<ExternalSupervisor>& destination;
	std::optional<int> completed;
	const NativeWorkContext service;

	// Use the same observation interval as the native transport, but
	// never wait on a silent peer inside an event callback.
	static int tick(sd_event_source* timer, uint64_t, void* userdata) {
		auto& watch = *static_cast<ListenerWatch*>(userdata);
		auto* event = sd_event_source_get_event(timer);
		if (!watch.owner.hasInputs()) return 0;
		if (watch.completed || watch.destination) return sd_event_exit(event, 1);
		if (int error = watch.owner.retireIfStopped()) {
			if (watch.owner.hasInputs()) return sd_event_exit(event, 1);
			watch.completed = error;
		}
		return 0;
	}

	static int prepare(sd_event_source* source, void* userdata) {
		auto& watch = *static_cast<ListenerWatch*>(userdata);
		if (!watch.owner.hasInputs()) return 0;
		auto* event = sd_event_source_get_event(source);
		const uint64_t interval = watch.owner.pollTimeoutMilliseconds() * 1000ULL;
		if (!watch.timer) {
			if (sd_event_add_time_relative(event, &watch.timer, CLOCK_MONOTONIC,
					interval, 1000, tick, &watch) < 0) return sd_event_exit(event, 1);
			return 0;
		}
		// Unrelated activity must not postpone an already armed check.
		int state;
		if (sd_event_source_get_enabled(watch.timer, &state) < 0) return sd_event_exit(event, 1);
		if (state == SD_EVENT_OFF &&
			(sd_event_source_set_time_relative(watch.timer, interval) < 0 ||
			 sd_event_source_set_enabled(watch.timer, SD_EVENT_ONESHOT) < 0))
			return sd_event_exit(event, 1);
		return 0;
	}

	static int dispatch(sd_event_source* source, int listener, uint32_t events, void* userdata) {
		auto& watch = *static_cast<ListenerWatch*>(userdata);
		auto* event = sd_event_source_get_event(source);
		if (events & (EPOLLERR | EPOLLHUP) || listener != watch.owner.listener())
			return sd_event_exit(event, 1);
		if (watch.owner) {
			// A bound record still needs the ordinary enrollment checks.
			// Success retires source. Never use it after this call.
			if (watch.completed || watch.destination) return sd_event_exit(event, 1);
			watch.completed = watch.enroll(watch.destination, watch.service);
			// A failure before consuming the record cannot be retried
			// by redispatching the same readable socket.
			return watch.owner ? sd_event_exit(event, 1) : 0;
		}
		int result = watch.owner.rejectUnregistered(listener);
		if (!result || result == -EAGAIN || result == -EINTR) return 0;
		return sd_event_exit(event, 1);
	}
public:
	ListenerWatch(ExternalSupervisor::LaunchAuthority& launch, std::optional<ExternalSupervisor>& session,
			NativeWorkContext context = {})
		: owner(launch), destination(session), service(std::move(context)) {}

	// The event owner must collect a failed attempt before binding a retry.
	std::optional<int> takeResult() {
		auto result = completed;
		completed.reset();
		return result;
	}
	ListenerWatch(const ListenerWatch&) = delete;
	ListenerWatch& operator=(const ListenerWatch&) = delete;
	~ListenerWatch() {
		sd_event_source_disable_unref(timer);
		sd_event_source_disable_unref(source);
	}

	int attach(sd_event* event) {
		if (source) return -EBUSY;
		if (!event) return -EINVAL;
		if (owner.listener() < 0) return -EBADF;
		int result = sd_event_add_io(event, &source, owner.listener(), EPOLLIN, dispatch, this);
		if (result < 0) return result;
		result = sd_event_source_set_prepare(source, prepare);
		if (result < 0) source = sd_event_source_disable_unref(source);
		return result;
	}

	// WaitExpired ends only the caller's wait. The launch keeps its own
	// deadline and the owner may continue driving the same attempt.
	enum class Outcome { Stopped, WaitExpired, Failed, Prepared, Enrolled };
	struct Result {
		Outcome outcome;
		int status;
	};

	static std::optional<Result> terminal(sd_event* event) {
		int code;
		const int result = sd_event_get_exit_code(event, &code);
		if (result == -ENODATA) return std::nullopt;
		if (result < 0) return Result{Outcome::Failed, result};
		if (sd_event_get_state(event) != SD_EVENT_FINISHED)
			code = sd_event_loop(event);
		return Result{Outcome::Stopped, code};
	}

	// Drive the owning thread, never a nested callback. A service stop
	// (even with exit code zero) must not release a waiting startup gate.
	Result run(NativeWorkContext::Clock::time_point end = NativeWorkContext::Clock::time_point::max(),
			StartWatch* start = nullptr) {
		using Clock = NativeWorkContext::Clock;
		if (!source) return {Outcome::Failed, -ENODATA};
		// The loop belongs to the caller. Successful enrollment drops source.
		auto* event = sd_event_source_get_event(source);
		for (;;) {
			if (auto stopped = terminal(event)) return *stopped;
			if (auto status = takeResult()) {
				if (*status) return {Outcome::Failed, *status};
				const int error = !destination || owner.hasInputs() || owner.listener() >= 0 || source
					? -EPROTO : destination->status();
				if (error) {
					destination.reset();
					return {Outcome::Failed, error};
				}
				return {Outcome::Enrolled, 0};
			}
			// Never fork or duplicate launch inputs inside an sd-bus callback.
			if (start && start->prepare(owner)) return {Outcome::Prepared, 0};
			uint64_t wait = UINT64_MAX;
			if (end != Clock::time_point::max()) {
				const auto remaining = std::chrono::duration_cast<std::chrono::microseconds>(end - Clock::now());
				if (remaining.count() <= 0) return {Outcome::WaitExpired, -ETIMEDOUT};
				wait = remaining.count();
			}
			const int result = sd_event_run(event, wait);
			if (result < 0) return {Outcome::Failed, result};
		}
	}

	// Bind the two private birth reports before dispatching the listener.
	// A queued connection alone must never select a launch. The authority
	// retains its original request deadline across both operations.
	Result enrollReported(pid_t& server, pid_t& init,
			std::unique_ptr<NativeExecGenerationObserver>* observer = nullptr) {
		if (observer && *observer) return {Outcome::Failed, -EBUSY};
		if (&server == &init) return {Outcome::Failed, -EINVAL};
		if (completed || destination || owner) return {Outcome::Failed, -EBUSY};
		if (!source) return {Outcome::Failed, -ENODATA};
		if (auto stopped = terminal(sd_event_source_get_event(source))) return *stopped;
		pid_t launcher = -1, child = -1;
		if (int error = owner.bindReported(launcher, child, service, observer))
			return {Outcome::Failed, error};
		auto result = run();
		if (result.outcome != Outcome::Enrolled) {
			destination.reset();
			return result;
		}
		// An escrow session cannot leave the event owner with a pending
		// gate. Validate the launch before releasing the waiting child.
		if (destination->awaitingObserver() != (observer != nullptr)) {
			destination.reset();
			return {Outcome::Failed, -EPROTO};
		}
		if (observer) {
			if (int error = destination->prepareMemoryObserver(*observer, service)) {
				// Cleanup has its own deadline. An undrained observer stays
				// with the worker, which must exit instead of serving a retry.
				if (*observer && (*observer)->retire().succeeded()) observer->reset();
				destination.reset();
				return {Outcome::Failed, error};
			}
		}
		server = launcher;
		init = child;
		return result;
	}

	// A previously bound launch is the only consumer during enrollment.
	// Remove the socket from polling before the owner can close it.
	int enroll(std::optional<ExternalSupervisor>& session, const NativeWorkContext& context = {}) {
		if (completed || &destination != &session) return -EBUSY;
		if (!source) return -ENODATA;
		if (session) return -EBUSY;
		if (!owner) return -ENODATA;
		int result = sd_event_source_set_enabled(source, SD_EVENT_OFF);
		if (result < 0) return result;
		timer = sd_event_source_disable_unref(timer);
		result = owner.enroll(session, context);
		if (!result) {
			source = sd_event_source_unref(source);
			return 0;
		}
		// The failed attempt consumed its record but kept the listener.
		// Never leave a running service silently unable to refuse peers.
		if (sd_event_source_set_enabled(source, SD_EVENT_ON) < 0)
			sd_event_exit(sd_event_source_get_event(source), 1);
		return result;
	}
};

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
