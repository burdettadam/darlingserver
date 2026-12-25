// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/blocking-work.hpp>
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
	BlockingCancellationDomain::Pause _imagePause, _attemptPause;

	template<class T>
	static bool sameOwner(const std::shared_ptr<T>& a, const std::shared_ptr<T>& b) noexcept {
		return a == b && !a.owner_before(b) && !b.owner_before(a);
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
				if (!imageLifetime || !selection->blockingDomain) return -ESTALE;
				if (!_imagePause.acquire(imageLifetime)) return -EBUSY;
				if (!_attemptPause.acquire(selection->blockingDomain)) {
					_imagePause.release();
					return -EBUSY;
				}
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
		if (_supervisor && (!_imagePause.holds(imageLifetime) || !selection ||
			!_attemptPause.holds(selection->blockingDomain))) return -ESTALE;
		if (_route != route || !sameOwner(_session, session) || !sameOwner(_selection, selection) ||
			!ExecPublication::sameOwner(_publication, publication) ||
			(selection && (!sameOwner(_plan, selection->standardPlan) ||
				!sameOwner(_supervisor, selection->supervisor)))) return -ESTALE;
		return 0;
	}

	int verifySources() {
		if (_route == Route::Unbound || _route == Route::Retired || (!_session && !_plan && !_supervisor)) return -ESTALE;
		int error = _supervisor ? _supervisor->verify(_plan) : 0;
		if (!_supervisor && _plan) error = _plan->verifySourceFlags();
		_verified = !error;
		return error;
	}

	bool needsVerification() const noexcept { return (_session || _plan || _supervisor) && !_verified; }
	void finishPublication() noexcept {
		if (_route != Route::Retired) return;
		_attemptPause.release();
		_imagePause.release();
	}
	bool canWait() const noexcept { return _route == Route::Ordinary; }

	template<class Task, class Validate, class Retire>
	int commit(Task* task, bool& publish, Validate validate, Retire retire) {
		publish = false;
		if (_route == Route::Unbound || _route == Route::Retired || needsVerification())
			return -ESTALE;
		ExecCredentialBackend credentials(task);
		if (!credentials) return -EAGAIN;
		if (_route != Route::Ordinary) {
			if (int error = validate()) return error;
			if (_publication && (!_plan || !_supervisor)) return -EOPNOTSUPP;
			if (int error = credentials.applySelected(*_selection, publish)) return error;
		} else {
			if (int error = credentials.recordOrdinaryExec()) return error;
		}
		_route = Route::Retired;
		retire();
		return 0;
	}
};
}
