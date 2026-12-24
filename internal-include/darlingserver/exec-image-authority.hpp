// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-credentials.hpp>
#include <darlingserver/filesystem-authority.hpp>
#include <optional>
#include <cerrno>

namespace DarlingServer::ExecImageAuthority {
// Select the plan from the immutable image. This grants no activation.
inline std::optional<dtape_exec_credential_policy_t> credentialPolicy(
	Filesystem::ExecutablePrivilegePolicy policy, const Filesystem::Records::Metadata& metadata) noexcept {
	using Policy = Filesystem::ExecutablePrivilegePolicy;
	if (policy == Policy::OrdinaryOnly &&
		dtape_exec_policy_matches_mode(dtape_exec_credential_policy_ordinary, metadata.mode))
		return dtape_exec_credential_policy_ordinary;
	if (policy == Policy::RestrictedCandidate &&
		dtape_exec_policy_matches_mode(dtape_exec_credential_policy_trusted_set_id, metadata.mode))
		return dtape_exec_credential_policy_trusted_set_id;
	return std::nullopt;
}

inline int executableCandidateStatus(Filesystem::ExecutablePrivilegePolicy policy,
	const Filesystem::Records::Metadata& metadata,
	const dtape_exec_credential_plan_t& plan) noexcept {
	if (credentialPolicy(policy, metadata) != plan.policy) return -EOPNOTSUPP;
	if (metadata.kind != Filesystem::Records::Kind::Regular ||
		!dtape_exec_fields_valid(metadata.uid, metadata.gid, metadata.mode) || !ExecCredentials::validPlanInputs(plan))
		return -EINVAL;
	if (!(metadata.mode & 0111)) return -EACCES;
	if (plan.executable_uid != metadata.uid || plan.executable_gid != metadata.gid ||
		plan.executable_mode != metadata.mode) return -ESTALE;
	return 0;
}
}
