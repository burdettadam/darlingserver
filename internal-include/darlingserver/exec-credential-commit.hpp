// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-credential-backend.hpp>
#include <darlingserver/exec-credential-plan.hpp>

namespace DarlingServer {
// One guest task transition. The caller keeps the task alive until notification
// completes. Admission and source ownership stay with the execution transaction.
class ExecCredentialCommit final {
	enum class Phase { Ready, Applying, Pending, Publishing, Finished };
	Phase _phase = Phase::Ready;
	const void* _pendingTask = nullptr;

	template<class Task, class Apply, class Retire>
	int perform(Task* task, Apply apply, Retire& retire) {
		if (!ready()) return -ESTALE;
		ExecCredentialBackend credentials(task);
		if (!credentials) return -EAGAIN;
		_phase = Phase::Applying;
		bool publish = false;
		if (int error = apply(credentials, publish)) {
			_phase = Phase::Ready;
			return error;
		}
		_pendingTask = publish ? task : nullptr;
		_phase = publish ? Phase::Pending : Phase::Finished;
		retire(); // Still under the task lock. The transition is already spent.
		return 0;
	}

public:
	ExecCredentialCommit() = default;
	ExecCredentialCommit(const ExecCredentialCommit&) = delete;
	ExecCredentialCommit& operator=(const ExecCredentialCommit&) = delete;

	bool ready() const noexcept { return _phase == Phase::Ready; }
	bool needsPublication() const noexcept { return _phase == Phase::Pending; }
	bool finished() const noexcept { return _phase == Phase::Finished; }

	template<class Task, class Retire>
	int ordinary(Task* task, Retire retire) {
		return perform(task, [](const auto& credentials, bool&) {
			return credentials.recordOrdinaryExec();
		}, retire);
	}

	template<class Task, class Plan, class Validate, class Retire>
	int selected(Task* task, const std::optional<Plan>& plan, Validate validate, Retire retire) {
		return perform(task, [&](const auto& credentials, bool& publish) {
			// The admission callback must not be able to substitute a different
			// valid executable after checking the original plan.
			const auto snapshot = plan;
			if (int error = validate()) return error;
			if (!ExecCredentials::samePlan(snapshot, plan)) return -ESTALE;
			return credentials.applyPlan(snapshot, publish);
		}, retire);
	}

	// The caller releases both task and Process locks before publication.
	template<class Task>
	int publishCredentials(Task* task) {
		if (!needsPublication() || task != _pendingTask) return -ESTALE;
		_phase = Phase::Publishing;
		dtape_task_publish_credentials(task);
		_pendingTask = nullptr;
		_phase = Phase::Finished;
		return 0;
	}
};
}
