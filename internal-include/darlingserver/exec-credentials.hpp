// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/duct-tape/credentials.h>
#include <darlingserver/exec-credential-plan.hpp>

namespace DarlingServer::ExecCredentials {
inline bool validPlanInputs(const dtape_exec_credential_plan_t& plan) noexcept {
	return dtape_exec_baseline_valid(&plan.before) &&
		dtape_exec_fields_valid(plan.executable_uid, plan.executable_gid, plan.executable_mode);
}
}
