// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-child.hpp>
#include <darlingserver/supervisor-event.hpp>

namespace DarlingServer::SupervisorEvent {
// Single event thread, one direct caller. The authority owns the gate until
// release. Afterwards the watch owns retirement even if the attempt expires.
// Block SIGCHLD before creation. Never dispatch from inside the gate callback.
class RuntimeCaller final : public ExternalSupervisor::LaunchAuthority::CallerWatch {
	using Authority = ExternalSupervisor::LaunchAuthority;
	sd_event* loop;
	sd_event_source* source = nullptr;
	FD lifetime;
	pid_t child = -1;
	RequestWatch requester;
	uid_t uid = 0;
	gid_t gid = 0;
	bool cancelled = false;
	std::optional<siginfo_t> result;

	static int exited(sd_event_source*, const siginfo_t* info, void* context) {
		auto& self = *static_cast<RuntimeCaller*>(context);
		self.result = *info;
		return 0; // sd-event reaps after returning from this callback.
	}

	int retire(int error) noexcept {
		requester.reset();
		source = sd_event_source_disable_unref(source);
		if (child > 0 && !result) NativeChild::killAndReap(child, lifetime.fd());
		child = -1;
		lifetime = {};
		return error;
	}

public:
	explicit RuntimeCaller(sd_event* event) : loop(event) {}
	RuntimeCaller(const RuntimeCaller&) = delete;
	RuntimeCaller& operator=(const RuntimeCaller&) = delete;
	~RuntimeCaller() { cancel(); }
	NativeWorkContext workContext(const NativeWorkContext& parent) const {
		return requester.workContext(parent);
	}
	void cancel() noexcept { retire(0); }

	int attach(const Authority& owner) noexcept override {
		if (!loop || source || lifetime || result || cancelled) return -EBUSY;
		sigset_t mask;
		if (sigprocmask(SIG_BLOCK, nullptr, &mask)) return -errno;
		if (sigismember(&mask, SIGCHLD) != 1) return -EINVAL;
		if (int error = owner.copyCallerLifetime(lifetime)) return error;
		auto cancel = [](void* context) { static_cast<RuntimeCaller*>(context)->cancelled = true; };
		SupervisorTransport::RequestLifetime peer;
		NativeWorkContext::Clock::time_point deadline;
		const auto* selected = owner.initialSelection();
		int error = selected ? owner.observeCallerRequest(peer, deadline) : -ENODATA;
		if (!error) {
			uid = selected->launcherUid;
			gid = selected->launcherGid;
			error = requester.follow(loop, peer, uid, gid, deadline - peer.retainedAt(), cancel, this);
		}
		if (!error) error = watchCaller(loop, owner, source, exited, this);
		if (!error) error = sd_event_source_get_child_pid(source, &child);
		if (error < 0 || child <= 1) {
			rollback();
			return error < 0 ? error : -EPROTO;
		}
		return 0;
	}

	void rollback() noexcept override {
		// Gate release failed. The launch authority alone must kill and reap.
		child = -1;
		retire(0);
	}

	// Drain a bounded startup caller. A clean event-loop stop is still shutdown,
	// never evidence that the caller exited successfully.
	int wait(siginfo_t& status) {
		if (!source) return -ENODATA;
		for (;;) {
			if (auto stop = ListenerWatch::terminal(loop))
				return retire(stop->status < 0 ? stop->status : -ESHUTDOWN);
			if (cancelled || result) {
				// Enrollment consumes the launch record. The watch retains
				// the original requester and deadline even after that point.
				if (int error = requester.status(uid, gid)) return retire(error);
				if (cancelled) return retire(-ECANCELED);
				if (result->si_pid != child) return retire(-EPROTO);
				status = *result;
				return retire(0);
			}
			int error = sd_event_run(loop, UINT64_MAX);
			if (error < 0) return retire(error);
		}
	}
};
}
