// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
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
	std::shared_ptr<const ExecPublication> _publication;
	bool _verified = false;
public:
	ExecTransaction() = default;
	ExecTransaction(const ExecTransaction&) = delete;
	ExecTransaction& operator=(const ExecTransaction&) = delete;

	int admit(bool selected, const std::shared_ptr<Session>& session,
		const std::shared_ptr<Selection>& selection,
		const std::shared_ptr<const ExecPublication>& publication) {
		if (selected != bool(selection) || (selected && (!session || publication))) return -ESTALE;
		const auto route = selected ? Route::Selected : publication ? Route::Published : Route::Ordinary;
		if (_route == Route::Unbound) {
			_route = route;
			_session = session;
			_selection = selection;
			_publication = publication;
			if (selection) _plan = selection->standardPlan;
			return 0;
		}
		if (_route != route || _session != session || _selection != selection ||
			!ExecPublication::sameOwner(_publication, publication) ||
			(selection && _plan != selection->standardPlan)) return -ESTALE;
		return 0;
	}

	int verifySources() {
		if (!_session || _route == Route::Retired) return -ESTALE;
		const int error = _plan ? _plan->verifySourceFlags() : 0;
		_verified = !error;
		return error;
	}

	bool completedPublication() const noexcept { return _route == Route::Retired && _publication; }
	bool canWait() const noexcept { return _route == Route::Ordinary; }

	template<class Task, class Validate, class Retire>
	int commit(Task* task, bool& publish, Validate validate, Retire retire) {
		publish = false;
		if (_route == Route::Unbound || _route == Route::Retired || (_session && !_verified))
			return -ESTALE;
		ExecCredentialBackend credentials(task);
		if (!credentials) return -EAGAIN;
		if (_route != Route::Ordinary) {
			if (int error = validate()) return error;
		}
		if (_route == Route::Selected) {
			if (int error = credentials.applySelected(*_selection, publish)) return error;
		} else {
			// Sealed image registration proves provenance only. Until the native
			// route supplies a credential plan, preserve ordinary saved IDs.
			if (int error = credentials.recordOrdinaryExec()) return error;
		}
		_route = Route::Retired;
		retire();
		return 0;
	}
};
}
