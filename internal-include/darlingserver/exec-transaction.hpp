// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-activation.hpp>
#include <darlingserver/exec-credential-commit.hpp>
#include <darlingserver/exec-publication.hpp>
#include <darlingserver/native-work.hpp>
#include <darlingserver/supervisor-issued-standards.hpp>
#include <darlingserver/supervisor-packet.hpp>
#include <darlingserver/process-lifetime.hpp>
#include <memory>
#include <type_traits>

namespace DarlingServer {
class ReplacementImageMemoryCapture;
// One completion call. Keep the initial route and its owners across every
// unlocked allocation. Only an ordinary transaction can wait for a task lock.
template<class Session, class Selection, class Plan>
class ExecTransaction final {
	enum class Route { Unbound, Ordinary, Published, Selected };
	Route _route = Route::Unbound;
	std::shared_ptr<Session> _session;
	std::shared_ptr<Selection> _selection;
	std::shared_ptr<const Plan> _plan;
	decltype(Selection::standardConfirmation) _confirmation;
	decltype(Selection::supervisor) _supervisor;
	decltype(Selection::credentialPlan) _credentialPlan;
	decltype(Selection::executable) _executable;
	decltype(Selection::image) _image;
	std::shared_ptr<const ExecPublication> _publication;
	bool _verified = false;
	// Borrowed only while RepairScope owns the exact stop exchange.
	struct HeldStop {
		const NativeWorkContext& context;
		int channel, lifetime;
		const SupervisorIssuedStandards::CredentialReply* credentials;

		// Nonblocking rejection checks only. A live service and target do
		// not establish observer exclusion or grant set-ID authority.
		int status() const {
			auto stop = context.checkpoint();
			if (stop.stop == NativeWorkStop::Cancelled) return -ESRCH;
			if (stop.stop == NativeWorkStop::TimedOut) return -ETIMEDOUT;
			if (stop.error) return stop.error;
			if (int error = processLifetimeStatus(lifetime, MissingLifetime::InvalidDescriptor)) return error;
			return SupervisorTransport::channelShutdownStatus(channel);
		}
	};
	const HeldStop* _held = nullptr;
	ExecCredentialCommit _credentials;
	std::shared_ptr<const BlockingCancellationDomain> _imageLifetime;
	ExecActivation _activation;
	bool _repairAcknowledged = false;

	template<class T>
	static bool sameOwner(const std::shared_ptr<T>& a, const std::shared_ptr<T>& b) noexcept {
		return a == b && !a.owner_before(b) && !b.owner_before(a);
	}
	bool matchesSelection() const noexcept {
		return _selection && ExecCredentials::samePlan(_credentialPlan, _selection->credentialPlan) &&
			sameOwner(_executable, _selection->executable) &&
			sameOwner(_image, _selection->image) &&
			sameOwner(_plan, _selection->standardPlan) &&
			sameOwner(_confirmation, _selection->standardConfirmation) &&
			sameOwner(_supervisor, _selection->supervisor);
	}
	bool hasVerifiedOwners() const noexcept {
		return matchesSelection() &&
			(!_supervisor || _activation.holds(_supervisor->gate, _imageLifetime, _selection->blockingDomain));
	}
public:
	ExecTransaction() = default;
	ExecTransaction(const ExecTransaction&) = delete;
	ExecTransaction& operator=(const ExecTransaction&) = delete;

	int admit(bool selected, const std::shared_ptr<Session>& session,
		const std::shared_ptr<Selection>& selection,
		const std::shared_ptr<const ExecPublication>& publication,
		const std::shared_ptr<BlockingCancellationDomain>& imageLifetime = {}) {
		if (!_credentials.ready()) return -ESTALE;
		if ((selected || publication) != bool(selection) || (selected && (!session || publication)) ||
			(selection && !selection->credentialPlan))
			return -ESTALE;
		const auto route = selected ? Route::Selected : publication ? Route::Published : Route::Ordinary;
		if (_route == Route::Unbound) {
			// Pause before unlocked descriptor verification, after the Process
			// has selected the attempt. A busy callback leaves the attempt retryable.
			if (selection && selection->supervisor) {
				if (int error = _activation.begin(selection->supervisor, imageLifetime,
					selection->blockingDomain)) return error;
				_imageLifetime = imageLifetime;
			}
			_route = route;
			_session = session;
			_selection = selection;
			_publication = publication;
			if (selection) {
				// Bound under the Process lock, before any unlocked source work.
				// The plan describes IDs and mode only. Retain the exact
				// authority-issued image and payload through task mutation.
				_executable = selection->executable;
				_image = selection->image;
				_credentialPlan = selection->credentialPlan;
				_plan = selection->standardPlan;
				_confirmation = selection->standardConfirmation;
				_supervisor = selection->supervisor;
			}
			return 0;
		}
		if (_supervisor && (!selection ||
			!_activation.holds(_supervisor->gate, imageLifetime, selection->blockingDomain))) return -ESTALE;
		if (_route != route || !sameOwner(_session, session) || !sameOwner(_selection, selection) ||
			!ExecPublication::sameOwner(_publication, publication) ||
			(selection && !hasVerifiedOwners())) return -ESTALE;
		return 0;
	}

	int verifySources() {
		if (_route == Route::Unbound || !_credentials.ready() || (!_session && !_plan && !_supervisor)) return -ESTALE;
		// An escrow launch can check its sources here, but only the
		// authenticated service stop verifies the live installed aliases.
		int error = 0;
		if (_supervisor && !_supervisor->gate.requiresRepairStop)
			error = _supervisor->verify(_activation, _plan);
		else if (_plan) error = _plan->verifySourceFlags();
		else if (_supervisor) return -ESTALE;
		_verified = !error;
		return error;
	}

	// Blocking lane, outside Process and task locks. The callback revalidates
	// the exact attempt under the Process lock, commits, then publishes outside
	// the locks. No success notice is possible for an unfinished transaction.
	template<class Capture, class Binding, class Image, class Lifetime, class CommitAndPublish, class Finish>
	NativeWorkOutcome withRepairStop(const NativeWorkContext& context, Capture& capture,
		const Binding& admit, const Image& image, const Lifetime& lifetime,
		const SupervisorIssuedStandards::Endpoints& endpoints, CommitAndPublish publish, Finish finish) {
		if (_route != Route::Selected || !_supervisor || !_plan || !_confirmation ||
			!_credentials.ready() || needsVerification()) return {-ESTALE};
		static_assert(std::is_same_v<Capture, ReplacementImageMemoryCapture>);
		if (_held || !_supervisor->matchesEscrow(capture, admit, lifetime) ||
			!sameOwner(_confirmation->plan, _plan) || !sameOwner(_confirmation->lifetime, lifetime)) return {-ESTALE};
		typename Capture::RepairScope scope;
		scope.endpoints = endpoints;
		if (capture.holdsCompletion() && _plan->mode() == Plan::Mode::RepairClosed) {
			if (!_credentialPlan || !_executable) return {-ESTALE};
			const auto& plan = *_credentialPlan;
			const auto& metadata = _executable->metadata();
			scope.uid = plan.before.real_uid;
			scope.gid = plan.before.real_gid;
			const decltype(plan.before) baseline{scope.uid, scope.uid, scope.uid, scope.gid, scope.gid, scope.gid};
			if (!dtape_exec_baseline_matches(&plan, &baseline, false) ||
				!dtape_exec_policy_matches_mode(plan.policy, plan.executable_mode) ||
				plan.executable_uid != metadata.uid || plan.executable_gid != metadata.gid ||
				plan.executable_mode != metadata.mode) return {-ESTALE};
			scope.command = SupervisorStandardProtocol::Command::fromExecutable(*_executable);
		}
		auto held = capture.exchangeRepairStop(scope, false, context, admit, image, lifetime, _plan, _confirmation->supervisor);
		if (!held.succeeded()) return held;
		{
			// The first source check preceded the blocking stop exchange.
			// Recheck the retained descriptions outside both owner locks.
			if (int error = _plan->verifySourceFlags()) return {error};
			const HeldStop stop{context, scope.channel.fd(), lifetime->fd(),
				scope.heldCredentials ? &*scope.heldCredentials : nullptr};
			if (int error = stop.status()) return {error};
			struct Reset { const HeldStop*& held; ~Reset() { held = nullptr; } } reset{_held};
			_held = &stop;
			if (int error = publish()) return {error};
		}
		if (!_credentials.finished()) return {-EPROTO};
		auto reply = capture.exchangeRepairStop(scope, true, context, admit, image, lifetime, _plan, _confirmation->supervisor);
		if (!reply.succeeded()) return reply;
		_repairAcknowledged = true;
		// The loader is still stopped. Only the locked owner may send this
		// one nonblocking packet. Failure leaves the channel guard armed.
		return {finish([&]() -> int {
			if (!capture.holdsCompletion()) return 0;
			const HeldStop stop{context, scope.channel.fd(), lifetime->fd(), nullptr};
			if (int error = stop.status()) return error;
			SupervisorIssuedStandards::Frame frame{};
			const bool preserve = _plan->mode() == Plan::Mode::PreserveExisting;
			if (int error = SupervisorIssuedStandards::finalized(admit, preserve,
					preserve ? _plan->openMask() : 7, frame)) return error;
#ifdef DSERVER_QUALIFY_SUPERVISED_TASK
			if (!preserve) {
				frame.format = htole32(SupervisorIssuedStandards::singleFinal);
				const SupervisorIssuedStandards::TerminalRequest final{frame, scope.endpoints};
				if (int error = sendSupervisorPacket(scope.channel.fd(), &final, sizeof(final))) return error;
			} else
#endif
			if (int error = sendSupervisorPacket(scope.channel.fd(), &frame, sizeof(frame))) return error;
			scope.channel = FD();
			if (!preserve) capture._forkReadySequence.store(admit.imageSequence, std::memory_order_release);
			else if (_credentialPlan && _executable && !_credentialPlan->before_tainted &&
					_credentialPlan->policy == dtape_exec_credential_policy_ordinary &&
					dtape_exec_policy_matches_mode(_credentialPlan->policy, _executable->metadata().mode)) {
				// A preserved ordinary image has no issued command. Publish only
				// after the owner finalized the same held image and credentials.
				capture._ordinaryForkReadySequence.store(admit.imageSequence, std::memory_order_release);
			}
			return 0;
		})};
	}

	// Only the synchronous callback can compare the authenticated held reply
	// against the current selection. No receipt survives publication or abort.
	int heldCredentialStatus(const SupervisorStandardProtocol::Binding& admit, bool terminal = false) const {
		if (!_held || !_held->credentials || !_selection || !_selection->executable ||
				!_selection->credentialPlan || !hasVerifiedOwners()) return -ESTALE;
		const auto& before = _selection->credentialPlan->before;
#ifdef DSERVER_QUALIFY_SUPERVISED_TASK
		if (terminal) return -EPERM;
		return SupervisorIssuedStandards::singleCredentialStatus(*_held->credentials, admit,
			SupervisorStandardProtocol::Command::fromExecutable(*_selection->executable),
			before.real_uid, before.real_gid);
#else
		return SupervisorIssuedStandards::heldCredentialStatus(*_held->credentials, admit,
			SupervisorStandardProtocol::Command::fromExecutable(*_selection->executable),
			before.real_uid, before.real_gid, terminal);
#endif
	}

	// Called under the Process lock after unlocked publication and again
	// before retiring a resumable attempt. Never use this for admission.
	int publicationStatus(const std::shared_ptr<Session>& session, const std::shared_ptr<Selection>& selection,
		const std::shared_ptr<const BlockingCancellationDomain>& imageLifetime) const noexcept {
		if (_route != Route::Selected || !_credentials.finished() || !_supervisor ||
			!sameOwner(_session, session) || !sameOwner(_selection, selection) || !matchesSelection())
			return -ESTALE;
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
		// Terminal qualification permanently seals both domains at commit.
		// Its borrowed receipt expires before final confirmation.
		if (_held && _held->credentials &&
				le32toh(_held->credentials->stop.format) == SupervisorIssuedStandards::terminalHold)
			return 0;
#endif
		return _activation.holdsPublication(_supervisor->gate, imageLifetime, selection->blockingDomain)
			? 0 : -ESTALE;
	}

	bool needsVerification() const noexcept { return (_session || _plan || _supervisor) && !_verified; }
	bool needsPublication() const noexcept { return _credentials.needsPublication(); }
	template<class Task>
	int publishCredentials(Task* task) { return _credentials.publishCredentials(task); }
	void finishPublication() noexcept {
		// Local token publication alone cannot release a supervised image.
		if (_supervisor && _supervisor->gate.requiresRepairStop && !_repairAcknowledged) return;
		if (_credentials.finished()) _activation.finishPublication();
	}
	bool canWait() const noexcept { return _route == Route::Ordinary && _credentials.ready(); }

	template<class Task, class Validate, class Retire>
	int commit(Task* task, Validate validate, Retire retire) {
		if (_route == Route::Unbound || !_credentials.ready() || needsVerification()) return -ESTALE;
		if (_route == Route::Ordinary) return _credentials.ordinary(task, retire);
		if (!hasVerifiedOwners()) return -ESTALE;
		if (_supervisor && _supervisor->gate.requiresRepairStop && !_held) return -EPERM;
		return _credentials.selected(task, _credentialPlan, [&] {
			if (_held) {
				if (int error = _held->status()) return error;
			}
			if (int error = validate()) return error;
			if ((_publication || _supervisor) && (!_plan || !_confirmation || !_supervisor))
				return -EOPNOTSUPP;
			// Process checks receipt liveness. Require that exact Confirm
			// owner, plan and paused attempt after the validation callback.
			if (!hasVerifiedOwners()) return -ESTALE;
			// The service can cancel its stop while its pidfd remains live.
			// Recheck under the task lock, without consuming a packet. After
			// mutation publication must finish even if the final ACK is lost.
			return _held ? _held->status() : 0;
		}, [&] {
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
			if (_supervisor && _held && _held->credentials &&
					le32toh(_held->credentials->stop.format) == SupervisorIssuedStandards::terminalHold)
				_activation.committedTerminal();
			else
#endif
			if (_supervisor) _activation.committed();
			retire();
		});
	}
};
}
