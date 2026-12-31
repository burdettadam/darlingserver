// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-activation.hpp>
#include <darlingserver/exec-credential-commit.hpp>
#include <darlingserver/exec-publication.hpp>
#include <darlingserver/native-work.hpp>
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
	int _heldChannel = -1;
	ExecCredentialCommit _credentials;
	std::shared_ptr<const BlockingCancellationDomain> _imageLifetime;
	ExecActivation _activation;

	template<class T>
	static bool sameOwner(const std::shared_ptr<T>& a, const std::shared_ptr<T>& b) noexcept {
		return a == b && !a.owner_before(b) && !b.owner_before(a);
	}
	bool hasVerifiedOwners() const noexcept {
		return _selection && ExecCredentials::samePlan(_credentialPlan, _selection->credentialPlan) &&
			sameOwner(_executable, _selection->executable) &&
			sameOwner(_image, _selection->image) &&
			sameOwner(_plan, _selection->standardPlan) &&
			sameOwner(_confirmation, _selection->standardConfirmation) &&
			sameOwner(_supervisor, _selection->supervisor) &&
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
	template<class Capture, class Binding, class Image, class Lifetime, class CommitAndPublish>
	NativeWorkOutcome withRepairStop(const NativeWorkContext& context, Capture& capture,
		const Binding& admit, const Image& image, const Lifetime& lifetime, CommitAndPublish publish) {
		if (_route != Route::Selected || !_supervisor || !_plan || !_confirmation ||
			!_credentials.ready() || needsVerification()) return {-ESTALE};
		static_assert(std::is_same_v<Capture, ReplacementImageMemoryCapture>);
		if (_heldChannel >= 0 || !_supervisor->matchesEscrow(capture, admit, lifetime) ||
			!sameOwner(_confirmation->plan, _plan) || !sameOwner(_confirmation->lifetime, lifetime)) return {-ESTALE};
		typename Capture::RepairScope scope;
		if (capture.holdsCompletion() && _plan->mode() == Plan::Mode::RepairClosed) {
			if (!_credentialPlan || !_executable) return {-ESTALE};
			const auto& plan = *_credentialPlan;
			const auto& payload = _executable->payload();
			const auto& metadata = _executable->metadata();
			scope.uid = plan.before.real_uid;
			scope.gid = plan.before.real_gid;
			const decltype(plan.before) baseline{scope.uid, scope.uid, scope.uid, scope.gid, scope.gid, scope.gid};
			if (!dtape_exec_baseline_matches(&plan, &baseline, false) ||
				!dtape_exec_policy_matches_mode(plan.policy, plan.executable_mode) ||
				plan.executable_uid != metadata.uid || plan.executable_gid != metadata.gid ||
				plan.executable_mode != metadata.mode) return {-ESTALE};
			scope.command.emplace(typename decltype(scope.command)::value_type{
				payload.size, payload.digest, metadata.uid, metadata.gid, metadata.mode});
		}
		auto held = capture.exchangeRepairStop(scope, false, context, admit, image, lifetime, _plan, _confirmation->supervisor);
		if (!held.succeeded()) return held;
		{
			if (int error = SupervisorTransport::channelShutdownStatus(scope.channel.fd())) return {error};
			struct Reset { int& channel; ~Reset() { channel = -1; } } reset{_heldChannel};
			_heldChannel = scope.channel.fd();
			if (int error = publish()) return {error};
		}
		if (!_credentials.finished()) return {-EPROTO};
		return capture.exchangeRepairStop(scope, true, context, admit, image, lifetime, _plan, _confirmation->supervisor);
	}

	bool needsVerification() const noexcept { return (_session || _plan || _supervisor) && !_verified; }
	bool needsPublication() const noexcept { return _credentials.needsPublication(); }
	template<class Task>
	int publishCredentials(Task* task) { return _credentials.publishCredentials(task); }
	void finishPublication() noexcept {
		if (_credentials.finished()) _activation.release();
	}
	bool canWait() const noexcept { return _route == Route::Ordinary && _credentials.ready(); }

	template<class Task, class Validate, class Retire>
	int commit(Task* task, Validate validate, Retire retire) {
		if (_route == Route::Unbound || !_credentials.ready() || needsVerification()) return -ESTALE;
		if (_route == Route::Ordinary) return _credentials.ordinary(task, retire);
		if (!hasVerifiedOwners()) return -ESTALE;
		if (_supervisor && _supervisor->gate.requiresRepairStop && _heldChannel < 0) return -EPERM;
		return _credentials.selected(task, _credentialPlan, [&] {
			if (int error = validate()) return error;
			if ((_publication || _supervisor) && (!_plan || !_confirmation || !_supervisor))
				return -EOPNOTSUPP;
			// Process checks receipt liveness. Require that exact Confirm
			// owner, plan and paused attempt after the validation callback.
			if (!hasVerifiedOwners()) return -ESTALE;
			// The service can cancel its stop while its pidfd remains live.
			// Recheck under the task lock, without consuming a packet. After
			// mutation publication must finish even if the final ACK is lost.
			return _heldChannel < 0 ? 0 : SupervisorTransport::channelShutdownStatus(_heldChannel);
		}, [&] {
			if (_supervisor) _activation.committed();
			retire();
		});
	}
};
}
