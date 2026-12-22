/**
 * This file is part of Darling.
 *
 * Copyright (C) 2021 Darling developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

// Private Process implementation, included by process.cpp.
int DarlingServer::Process::guestUID(uint32_t& uid) {
	dtape_credentials_t result;
	int code = credentials(dserver_credential_get, 0, 0, result);
	if (code == 0) uid = result.effective_uid;
	return code;
};

int DarlingServer::Process::credentials(uint32_t operation, uint32_t first, uint32_t second, dtape_credentials_t& result, bool* tainted) {
	for (;;) {
		// Exec replaces the task under _rwlock. Keep it stable through the
		// transition, but never suspend a microthread while holding this native
		// lock. A contended attempt waits outside it, then selects the task again.
		std::unique_ptr<dtape_task_t, decltype(&dtape_task_release)> task(nullptr, dtape_task_release);
		dtape_credential_status_t status = dtape_credential_invalid;
		bool publish = false;
		bool applied = false;
		{
			std::shared_lock lock(_rwlock);
			if (_dead || !_dtapeTask) return -ESRCH;
			if ((_activeExecAttempt != 0 || (_hasSelectedStartupFilesystemLocked() &&
				!_pendingExecAttempts.empty())) && operation != dserver_credential_get) return -EBUSY;
			dtape_task_retain(_dtapeTask);
			task.reset(_dtapeTask);
			if (dtape_task_try_lock_credentials(task.get())) {
				status = dtape_task_credentials_locked(task.get(), operation, first, second, &result, &publish);
				if (status == dtape_credential_success && tainted) {
					*tainted = dtape_task_is_tainted_locked(task.get());
				}
				dtape_task_unlock_credentials(task.get());
				applied = true;
			}
		}
		if (!applied) {
			dtape_task_wait_for_credentials(task.get());
			continue;
		}

		// Notification takes the task lock again; final release may retire the
		// Process context. Both therefore run after releasing _rwlock.
		if (publish) dtape_task_publish_credentials(task.get());
		switch (status) {
			case dtape_credential_success: return 0;
			case dtape_credential_invalid: return -EINVAL;
			case dtape_credential_denied: return -EPERM;
			case dtape_credential_unsupported: return -EOPNOTSUPP;
		}
		return -EINVAL;
	}
};

int DarlingServer::Process::credentialSnapshot(dserver_process_info_t& result) {
	for (;;) {
		std::unique_ptr<dtape_task_t, decltype(&dtape_task_release)> task(nullptr, dtape_task_release);
		dserver_process_info_t snapshot = {};
		bool complete = false;
		{
			// This lock fixes task selection and groups. The task-lock attempt
			// cannot suspend while holding the native Process lock.
			std::shared_lock lock(_rwlock);
			if (_dead || !_dtapeTask || !_pidfd) return -ESRCH;
			if (int status = processLifetimeStatus(_pidfd->fd()); status != 0) return status;
			if (_groups.size() > DSERVER_GROUPS_MAX) return -EOVERFLOW;
			dtape_task_retain(_dtapeTask);
			task.reset(_dtapeTask);
			if (dtape_task_try_lock_credentials(task.get())) {
				dtape_credentials_t ids;
				size_t groupCount = 0;
				if (copyCredentialProjectionLocked(task.get(), _groups, ids, snapshot.groups,
					DSERVER_GROUPS_MAX, groupCount)) {
					snapshot.eternal_id = eternalID();
					snapshot.real_uid = ids.real_uid;
					snapshot.effective_uid = ids.effective_uid;
					snapshot.saved_uid = ids.saved_uid;
					snapshot.real_gid = ids.real_gid;
					snapshot.effective_gid = ids.effective_gid;
					snapshot.saved_gid = ids.saved_gid;
					snapshot.group_count = groupCount;
					snapshot.is_64_bit = is64Bit();
					complete = true;
				}
				dtape_task_unlock_credentials(task.get());
				if (!complete) return -EINVAL;
				if (int status = processLifetimeStatus(_pidfd->fd()); status != 0) return status;
			}
		}
		if (complete) {
			result = snapshot;
			return 0;
		}
		// Waiting on a retained old task is only a readiness hint. A task may
		// have been replaced or the Process may have died; retry selection.
		dtape_task_wait_for_credentials(task.get());
	}
};

std::vector<uint32_t> DarlingServer::Process::groups() const {
	std::shared_lock lock(_rwlock);
	return _groups;
};

int DarlingServer::Process::setGroups(std::vector<uint32_t> groups) {
	if (groups.size() > DSERVER_GROUPS_MAX) return -EINVAL;
	for (;;) {
		std::unique_ptr<dtape_task_t, decltype(&dtape_task_release)> task(nullptr, dtape_task_release);
		int result = -EINVAL;
		bool completed = false;
		{
			// Keep task selection, permission and group publication together.
			// A failed task-lock attempt waits only after releasing this lock.
			std::unique_lock lock(_rwlock);
			if (_dead || !_dtapeTask) return -ESRCH;
			if (_activeExecAttempt != 0 || (_hasSelectedStartupFilesystemLocked() &&
				!_pendingExecAttempts.empty())) return -EBUSY;
			dtape_task_retain(_dtapeTask);
			task.reset(_dtapeTask);
			if (dtape_task_try_lock_credentials(task.get())) {
				dtape_credentials_t credentials;
				bool publish = false;
				auto status = dtape_task_credentials_locked(task.get(), dserver_credential_get,
					0, 0, &credentials, &publish);
				if (status == dtape_credential_success) {
					result = credentials.effective_uid == 0 ? 0 : -EPERM;
					if (result == 0) {
						// The incoming vector was allocated before either lock. Swap
						// cannot throw, and old storage is freed after unlocking.
						_groups.swap(groups);
					}
				}
				dtape_task_unlock_credentials(task.get());
				completed = true;
			}
		}
		if (completed) return result;
		dtape_task_wait_for_credentials(task.get());
	}
};
