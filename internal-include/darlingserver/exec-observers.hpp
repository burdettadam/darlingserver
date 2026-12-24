// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/duct-tape/credentials.h>
#include <cerrno>
#include <optional>

namespace DarlingServer::ExecObservers {
enum class Requirement { PreserveExisting, ResetBeforeCredentials };

inline bool permitsAttach(const std::optional<dtape_exec_credential_plan_t>& plan) noexcept {
	return plan && plan->policy == dtape_exec_credential_policy_ordinary;
}

inline int tracerStatus(Requirement requirement, bool attached) noexcept {
	return attached && requirement == Requirement::ResetBeforeCredentials ? -EPERM : 0;
}

inline int retirementStatus(dtape_exec_credential_policy_t policy, bool predecessorRetired) noexcept {
	if (policy == dtape_exec_credential_policy_ordinary) return 0;
	if (policy != dtape_exec_credential_policy_trusted_set_id) return -EOPNOTSUPP;
	return predecessorRetired ? 0 : -EPROTO;
}
}
