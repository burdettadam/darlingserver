// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/duct-tape/credentials.h>

namespace DarlingServer::ExecCredentials {
inline bool sameCredentials(const dtape_exec_credential_plan_t& a,
	const dtape_exec_credential_plan_t& b) noexcept {
	return dtape_exec_baseline_matches(&a, &b.before, b.before_tainted) &&
		a.executable_uid == b.executable_uid &&
		a.executable_gid == b.executable_gid && a.executable_mode == b.executable_mode && a.policy == b.policy;
}

inline bool validPlanInputs(const dtape_exec_credential_plan_t& plan) noexcept {
	return dtape_exec_baseline_valid(&plan.before) &&
		dtape_exec_fields_valid(plan.executable_uid, plan.executable_gid, plan.executable_mode);
}
}
