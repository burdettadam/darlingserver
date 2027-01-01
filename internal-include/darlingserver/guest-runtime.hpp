// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/supervisor-service.hpp>
#include <darlingserver/supervisor-account.hpp>
#include <darlingserver/runtime-caller.hpp>

namespace DarlingServer::SupervisorService {
#ifdef DSERVER_QUALIFY_SUDO_COMMAND
// Keep the original errno for an incomplete drain where possible, but never
// let a failure produce a reserved qualification milestone.
constexpr int incompleteDrainStatus(int failure) noexcept {
	if (failure >= 0 || failure < -126) return 127;
	const int reason = -failure;
	return reason >= 76 && reason <= 82 ? 127 : reason;
}
#endif

// One Linux service instance per selected installation. A restart must
// reopen the installation and bind fresh listeners. Never carry an attempt
// across instances or let a client choose a dispatch mode.
class RuntimeIntake {
	sigset_t callerMask{};
public:
	enum class Outcome { Stopped, Failed, Withdrawn, Unconfirmed, OrdinaryReady };
	struct Result {
		Outcome outcome;
		int status;
	};

protected:
	RuntimeIntake() = default;
	static bool stopping() noexcept { return Intake::stopping(); }
	~RuntimeIntake() = default;
	std::optional<Authority> owner;
	std::vector<gid_t> expectedGroups;
	std::unique_ptr<sd_event, decltype(&sd_event_unref)> loop{nullptr, sd_event_unref};
	// Detach both watches before closing their event loop or authority.
	std::optional<Intake> intake;
	bool running = false;

	Result finish(Outcome outcome, int status) {
		running = false;
		return {outcome, status};
	}

public:
	RuntimeIntake(const RuntimeIntake&) = delete;
	RuntimeIntake& operator=(const RuntimeIntake&) = delete;

	int start(gid_t& group) { return start(group, SupervisorPolicy::Interaction::None); }

protected:
	struct ManagedAccount { uid_t uid; gid_t gid; };
	int start(gid_t& group, SupervisorPolicy::Interaction mode,
			std::optional<ManagedAccount> account = std::nullopt, bool command = false) {
		if (owner) return -EBUSY;
		if (int error = openInstallation(owner, group)) return error;
		const auto* selected = owner->initialSelection();
		if (!selected) return -ENODATA;
		// Validate the independently configured account before binding the
		// start endpoint or announcing readiness to the service manager.
		if (account && (group != account->gid || !selected->matchesLauncher(account->uid, account->gid)))
			return -EPERM;
		if (int error = resolveLauncherGroups(*selected, expectedGroups)) return error;
		sd_event* event = nullptr;
		int result = sd_event_new(&event);
		if (result < 0) return result;
		loop.reset(event);
		// Snapshot the inherited mask before sd-event takes ownership of
		// termination signals. Reuse it for every direct caller.
		if (sigprocmask(SIG_BLOCK, nullptr, &callerMask)) return -errno;
		result = sd_event_set_signal_exit(event, 1);
		if (result < 0) return result;
		intake.emplace(*owner, mode, command);
		if (int error = intake->attach(event, group)) return error;
		running = true;
		return 0;
	}

private:
	// Before cloning, the authority preserves the prepared attempt for
	// its owner. After a failed clone or gate release it already retired
	// the attempt. Never reuse a request or clear an active caller.
	int withdrawAttempt(int error) {
		if (owner->hasInputs()) {
			if (int cleanup = owner->withdrawPrepared()) {
				running = false;
				return cleanup;
			}
		}
		return error;
	}

	// The service supplies the expected identity, never the connecting
	// process. Keep the NSS snapshot intact for subsequent attempts.
	pid_t createPreparedCaller(int (*validate)(int), Authority::CallerDelivery& delivery,
			Authority::CallerWatch& watch, bool observed) try {
		if (!running || !owner || !owner->hasInputs()) return -ENODATA;
		const auto* selected = owner->initialSelection();
		if (!selected) return withdrawAttempt(-ENODATA);
		// An absent optional procRoot selects the ambient view. Do not
		// fall back to it on failure to pin the service's own mount.
		FD root(open("/proc", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		if (!root) return withdrawAttempt(-errno);
		FD user(openat(root.fd(), "self/ns/user", O_RDONLY | O_CLOEXEC));
		if (!user) return withdrawAttempt(-errno);
		// The single event thread keeps SIGCHLD blocked across retries.
		// Only the released child restores the pre-service mask.
		sigset_t childSignal;
		sigemptyset(&childSignal);
		sigaddset(&childSignal, SIGCHLD);
		if (sigprocmask(SIG_BLOCK, &childSignal, nullptr)) return withdrawAttempt(-errno);
		const pid_t pid = owner->createCaller({selected->launcherUid, selected->launcherGid,
			expectedGroups, std::move(user), std::move(root)}, validate, delivery, observed, {}, &watch);
		if (!pid && sigprocmask(SIG_SETMASK, &callerMask, nullptr)) _exit(126);
		return pid < 0 ? withdrawAttempt(pid) : pid;
	} catch (const std::bad_alloc&) { return withdrawAttempt(-ENOMEM); }

protected:
	// Keep intake exclusive until both the direct child and its launch
	// record are retired. A child exit alone never implies guest readiness.
	class DirectCaller final {
		RuntimeIntake& runtime;
		std::optional<SupervisorEvent::StartWatch::DispatchScope> scope;
		SupervisorEvent::RuntimeCaller watch;
		const bool observed;
		std::unique_ptr<NativeExecGenerationObserver> observer;

		int drain() noexcept {
			if (!observer) return 0;
			try {
				const auto result = observer->retire();
				if (!result.succeeded()) return result.error ? result.error : -ETIMEDOUT;
				observer.reset();
				return 0;
			} catch (...) { return -EIO; }
		}
		enum class State { Fresh, Waiting, Enrolled, Done } state = State::Fresh;

		#ifdef DSERVER_QUALIFY_SUDO_COMMAND
        int qualificationFailure = 0;
#endif
		int retireAttempt(int error) {
#ifdef DSERVER_QUALIFY_SUDO_COMMAND
            if (!qualificationFailure) qualificationFailure = error;
#endif
			runtime.running = false;
			state = State::Done;
			const int cleanup = drain();
			watch.cancel();
			runtime.intake->retireCaller();
			return cleanup ? cleanup : error;
		}
	public:
		enum class Profile { Ordinary, Observed };
		explicit DirectCaller(RuntimeIntake& service, Profile profile = Profile::Ordinary)
			: runtime(service), watch(service.loop.get()), observed(profile == Profile::Observed) {
			if (service.running && service.owner->hasInputs())
				service.intake->claimCaller(scope);
		}
		~DirectCaller() {
			// Only the successful claimant may withdraw an unused request.
			if (*this && state == State::Fresh) runtime.withdrawAttempt(-ECANCELED);
			if (state == State::Waiting || state == State::Enrolled) retireAttempt(-ECANCELED);
			// An incomplete drain must end the owning worker. EXITKILL
			// covers tasks whose creation event could not be collected.
			if (observer) {
#ifdef DSERVER_QUALIFY_SUDO_COMMAND
                _exit(incompleteDrainStatus(qualificationFailure));
#else
                _exit(1);
#endif
            }
		}
		explicit operator bool() const { return scope && *scope; }

		pid_t create(int (*validate)(int), Authority::CallerDelivery& delivery) {
			if (!*this || state != State::Fresh) return -EBUSY;
			pid_t pid = runtime.createPreparedCaller(validate, delivery, watch, observed);
			state = pid > 0 ? State::Waiting : State::Done;
			return pid;
		}

		// Enrollment consumes this service instance. Even on failure the
		// report pair cannot be reused. The watch still owns the caller.
		int enroll(pid_t& server, pid_t& init) {
			if (state != State::Waiting) return -ENODATA;
			runtime.running = false;
			if (int error = runtime.intake->enrollCaller(server, init, observed ? &observer : nullptr))
				return retireAttempt(error);
			state = State::Enrolled;
			return 0;
		}

		int enroll() {
			pid_t server, init;
			return enroll(server, init);
		}

		// Only the thread driving this one-shot caller owns the native
		// generation. The session and observer expire together at wait.
		NativeExecGenerationObserver* enrolledObserver() const {
			return state == State::Enrolled ? observer.get() : nullptr;
		}
		ExternalSupervisor* observedSession() const {
			return enrolledObserver() && runtime.intake->session ? &*runtime.intake->session : nullptr;
		}

		NativeWorkContext workContext() const {
			return watch.workContext(NativeWorkContext(Intake::stopping));
		}

		int bootstrapOrdinary(SupervisorCaptureBinding& replacement,
				ExternalSupervisor::OrdinaryCompletion completion, std::optional<uint8_t>& commandExit) {
			auto* session = observedSession();
			if (!session) return -ENOTCONN;
			if (int error = session->bootstrapOrdinary(*observer, replacement, workContext(), completion, commandExit))
				return retireAttempt(error);
			return 0;
		}

		int retireObserved() {
			if (!observedSession()) return -ENODATA;
			if (int error = retireAttempt(0)) return error;
			return runtime.owner->hasInputs() ? -EBUSY : 0;
		}

		int wait(siginfo_t& status) {
			// This drains a bounded startup attempt only. Enrollment does
			// not extend the request into a long-lived guest session.
			if (state == State::Enrolled) {
				if (int error = drain()) {
					state = State::Done;
					watch.cancel();
					runtime.intake->retireCaller();
					return error;
				}
				int error = watch.wait(status);
				state = State::Done;
				runtime.intake->retireCaller();
				return error;
			}
			if (state != State::Waiting) return -ENODATA;
			if (observed) return -EBUSY;
			state = State::Done;
			siginfo_t child{};
			int error = watch.wait(child);
			// The listener timer may win the race with the child or
			// requester callback. Drain its completion before any retry.
			int retired = runtime.intake->collectCaller();
			if (runtime.owner->hasInputs() || !retired ||
					SupervisorEvent::ListenerWatch::terminal(runtime.loop.get())) {
				runtime.running = false;
				return error ? error : -EPROTO;
			}
			// Preserve expiry already observed by the listener before a
			// later requester disconnect reached the caller watch.
			if (error == -ECANCELED && retired == -ETIMEDOUT) return retired;
			if (error) return error;
			if (retired != -ESRCH) return retired;
			status = child;
			return 0;
		}
	};

	// Only an empty result hands a checked, still-owned attempt to the driver.
	std::optional<Result> prepare(Clock::time_point until) {
		if (!running) return Result{Outcome::Failed, -ENODATA};
		using Input = SupervisorEvent::ListenerWatch::Outcome;
		const auto handoff = intake->next(until);
		if (handoff.outcome == Input::Stopped)
			return finish(Outcome::Stopped, handoff.status);
		if (handoff.outcome != Input::Prepared || handoff.status)
			return finish(Outcome::Failed, handoff.status ? handoff.status : -EPROTO);
		if (*owner || !owner->hasInputs()) return finish(Outcome::Failed, -EPROTO);

		// A disappearing requester ends this attempt, not the service.
		if (int error = owner->retireIfStopped()) {
			if (owner->hasInputs()) return finish(Outcome::Failed, error);
			return Result{Outcome::Withdrawn, error};
		}
		if (int mismatch = owner->checkPreparedGroups(expectedGroups)) {
			if (int error = owner->withdrawPrepared()) return finish(Outcome::Failed, error);
			return Result{Outcome::Withdrawn, mismatch};
		}
		return std::nullopt;
	}
};

class GuestRuntime final : public RuntimeIntake {
public:
	enum class Mode { Refuse, OrdinaryProbe };
private:
	const Mode mode;
public:
	explicit GuestRuntime(Mode selected) : mode(selected) {}

	Result next(Clock::time_point until = Clock::time_point::max()) {
		if (auto result = prepare(until)) return *result;
		using Input = SupervisorEvent::ListenerWatch::Outcome;
		const bool ready = mode == Mode::OrdinaryProbe && intake->probe();
		// Distinguish a worker that took the request from refusal before
		// transfer. Fallback cleanup must never count as a completed handoff.
		const bool retained = owner->hasInputs();
		if (retained) {
			if (int error = owner->withdrawPrepared()) return finish(Outcome::Failed, error);
			if (ready) return finish(Outcome::Failed, -EPROTO);
		}
		// Dispatch also drives the event loop. A stop there is terminal even
		// when the event exit code is zero and the worker has disconnected.
		if (auto stopped = SupervisorEvent::ListenerWatch::terminal(loop.get()))
			return finish(stopped->outcome == Input::Stopped ? Outcome::Stopped : Outcome::Failed, stopped->status);
		if (retained) return {Outcome::Withdrawn, 0};
		return {ready ? Outcome::OrdinaryReady : Outcome::Unconfirmed, 0};
	}

	int serve() {
		for (;;) {
			const auto result = next();
			if (result.outcome == Outcome::Stopped || result.outcome == Outcome::Failed)
				return result.status;
		}
	}
};
}
