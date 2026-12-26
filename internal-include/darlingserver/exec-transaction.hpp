// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-activation.hpp>
#include <darlingserver/exec-credential-backend.hpp>
#include <darlingserver/exec-publication.hpp>
#include <memory>

namespace DarlingServer {
// One completion call. Keep the initial route and its owners across every
// unlocked allocation. Only an ordinary transaction can wait for a task lock.
template<class Session, class Selection, class Plan>
class ExecTransaction final {
	enum class Route { Unbound, Ordinary, Published, Selected, Retired };
	Route _route = Route::Unbound;
	std::shared_ptr<Session> _session;
	std::shared_ptr<Selection> _selection;
	std::shared_ptr<const Plan> _plan;
	decltype(Selection::supervisor) _supervisor;
	std::shared_ptr<const ExecPublication> _publication;
	bool _verified = false;
	// Process retains the exact task across the unlocked notification.
	const void* _pendingTask = nullptr;
	bool _publishing = false;
	std::shared_ptr<const BlockingCancellationDomain> _imageLifetime;
	ExecActivation _activation;

	template<class T>
	static bool sameOwner(const std::shared_ptr<T>& a, const std::shared_ptr<T>& b) noexcept {
		return a == b && !a.owner_before(b) && !b.owner_before(a);
	}
	bool hasVerifiedOwners() const noexcept {
		return _selection && sameOwner(_plan, _selection->standardPlan) &&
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
		if ((selected || publication) != bool(selection) || (selected && (!session || publication)))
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
				_plan = selection->standardPlan;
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
		if (_route == Route::Unbound || _route == Route::Retired || (!_session && !_plan && !_supervisor)) return -ESTALE;
		int error = _supervisor ? _supervisor->verify(_activation, _plan) : 0;
		if (!_supervisor && _plan) error = _plan->verifySourceFlags();
		_verified = !error;
		return error;
	}

	bool needsVerification() const noexcept { return (_session || _plan || _supervisor) && !_verified; }
	bool needsPublication() const noexcept { return _pendingTask && !_publishing; }
	template<class Task>
	int publishCredentials(Task* task) {
		if (_route != Route::Retired || !needsPublication() || task != _pendingTask) return -ESTALE;
		_publishing = true;
		dtape_task_publish_credentials(task);
		_pendingTask = nullptr;
		_publishing = false;
		return 0;
	}
	void finishPublication() noexcept {
		if (_route != Route::Retired || _pendingTask) return;
		_activation.release();
	}
	bool canWait() const noexcept { return _route == Route::Ordinary; }

	template<class Task, class Validate, class Retire>
	int commit(Task* task, Validate validate, Retire retire) {
		bool publish = false;
		if (_route == Route::Unbound || _route == Route::Retired || needsVerification())
			return -ESTALE;
		ExecCredentialBackend credentials(task);
		if (!credentials) return -EAGAIN;
		if (_route != Route::Ordinary) {
			if (int error = validate()) return error;
			if ((_publication || _supervisor) && (!_plan || !_supervisor)) return -EOPNOTSUPP;
			// Validation may have crossed a callback boundary. Bind the task
			// mutation to the same plan, supervisor and paused attempt.
			if (!hasVerifiedOwners()) return -ESTALE;
			if (int error = credentials.applySelected(*_selection, publish)) return error;
		} else {
			if (int error = credentials.recordOrdinaryExec()) return error;
		}
		if (_supervisor) _activation.committed();
		if (publish) _pendingTask = task;
		_route = Route::Retired;
		retire();
		return 0;
	}
};
}
