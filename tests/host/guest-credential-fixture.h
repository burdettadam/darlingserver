// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/rpc-supplement.h>

// Start from a fresh guest task. Drop the group before dropping the user.
static inline void fixture_drop_ids(dtape_task_t* task, uint32_t uid, uint32_t gid) {
	dtape_credentials_t result;
	if (dtape_task_credentials(task, dserver_credential_setgid, gid, 0, &result) != dtape_credential_success ||
		dtape_task_credentials(task, dserver_credential_setuid, uid, 0, &result) != dtape_credential_success) abort();
}

// Snapshot stress tests alternate independent fixture generations under the
// mock task lock. No real task can regain its initial IDs through this helper.
static inline void fixture_next_generation(dtape_task_t* task, uint32_t uid, uint32_t gid) {
	dtape_credentials_t result;
	bool groupChanged, userChanged;
	task_lock(&task->xnu_task);
	dtape_task_initialize_credentials(task, NULL);
	if (dtape_task_credentials_locked(task, dserver_credential_setgid, gid, 0, &result, &groupChanged) != dtape_credential_success ||
		dtape_task_credentials_locked(task, dserver_credential_setuid, uid, 0, &result, &userChanged) != dtape_credential_success) abort();
	task_unlock(&task->xnu_task);
	if (groupChanged || userChanged) dtape_task_publish_credentials(task);
}
