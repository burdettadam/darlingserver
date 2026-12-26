// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <optional>

namespace DarlingServer::ExecCredentials {
// Compare guest state through the task backend. Plans have padding, and
// numeric credential equality alone cannot prove an unchanged taint history.
template<class Plan>
inline auto sameCredentials(const Plan& a, const Plan& b) noexcept
	-> decltype(dtape_exec_baseline_matches(&a, &b.before, b.before_tainted)) {
	return dtape_exec_baseline_matches(&a, &b.before, b.before_tainted) &&
		a.executable_uid == b.executable_uid &&
		a.executable_gid == b.executable_gid && a.executable_mode == b.executable_mode && a.policy == b.policy;
}

template<class Plan>
inline auto sameCredentials(const Plan& a, const Plan& b) noexcept -> decltype(a == b) {
	return a == b;
}

template<class Plan>
inline bool samePlan(const std::optional<Plan>& admitted, const std::optional<Plan>& current) noexcept {
	return admitted && current && sameCredentials(*admitted, *current);
}
}
