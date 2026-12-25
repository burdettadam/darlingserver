// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cerrno>

namespace DarlingServer {
// The caller retains the task and holds Process's lock. Never wait while
// either lock is held. The task implementation owns all ID and token changes.
template<class Task>
class ExecCredentialBackend final {
	Task* const _task;
public:
	explicit ExecCredentialBackend(Task* task) :
		_task(task && dtape_task_try_lock_credentials(task) ? task : nullptr) {}
	ExecCredentialBackend(const ExecCredentialBackend&) = delete;
	ExecCredentialBackend& operator=(const ExecCredentialBackend&) = delete;
	~ExecCredentialBackend() {
		if (_task) dtape_task_unlock_credentials(_task);
	}
	explicit operator bool() const noexcept { return _task != nullptr; }

	template<class Metadata, class Policy, class Plan>
	int prepare(const Metadata& metadata, Policy policy, Plan& plan) const {
		if (!_task) return -EAGAIN;
		return dtape_task_plan_exec_credentials_locked(_task, metadata.uid, metadata.gid,
			metadata.mode, policy, &plan) ? 0 : -EINVAL;
	}

	int recordOrdinaryExec() const {
		if (!_task) return -EAGAIN;
		dtape_task_credentials_on_exec_locked(_task);
		return 0;
	}

	template<class Selection>
	int applySelected(const Selection& selected, bool& publish) const {
		publish = false;
		if (!_task) return -EAGAIN;
		if (!selected.credentialPlan) return -ESTALE;
		return dtape_task_apply_exec_credentials_locked(_task, &*selected.credentialPlan,
			&publish) ? 0 : -ESTALE;
	}
};
}
