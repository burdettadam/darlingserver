// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-credential-backend.hpp>
#include <memory>

namespace DarlingServer {
// One completion call. Pin owners across allocation and ordinary lock retries.
// Retire the image under both locks, then let Process publish after unlock.
template<class Session, class Selection, class Plan>
class ExecTransaction final {
	std::shared_ptr<Session> _session;
	std::shared_ptr<Selection> _selection;
	std::shared_ptr<const Plan> _plan;
	bool _verified = false;
	bool _committed = false;
public:
	ExecTransaction() = default;
	ExecTransaction(const ExecTransaction&) = delete;
	ExecTransaction& operator=(const ExecTransaction&) = delete;

	int pin(const std::shared_ptr<Session>& session, const std::shared_ptr<Selection>& selection) {
		if (_session || !session || _committed) return -ESTALE;
		_session = session;
		_selection = selection;
		if (selection) _plan = selection->standardPlan;
		return 0;
	}
	int verifySources() {
		if (!_session || _committed) return -ESTALE;
		const int error = _plan ? _plan->verifySourceFlags() : 0;
		_verified = !error;
		return error;
	}

	int admission(bool selected, const std::shared_ptr<Session>& session,
		const std::shared_ptr<Selection>& selection) const {
		if (selected != bool(selection) || (selected && !session)) return -ESTALE;
		if (_session && (_session != session || _selection != selection ||
			(selection && _plan != selection->standardPlan))) return -ESTALE;
		return 0;
	}

	template<class Task, class Validate, class Retire>
	int commit(Task* task, bool selected, bool& publish, Validate validate, Retire retire) {
		publish = false;
		if (_committed || selected != bool(_selection) || (_session && !_verified)) return -ESTALE;
		ExecCredentialBackend credentials(task);
		if (!credentials) return -EAGAIN;
		if (_selection) {
			if (int error = validate()) return error;
		}
		if (int error = credentials.apply(_selection.get(), publish)) return error;
		_committed = true;
		retire();
		return 0;
	}
};
}
