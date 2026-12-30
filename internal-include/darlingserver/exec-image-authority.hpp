// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-credentials.hpp>
#include <darlingserver/exec-credential-backend.hpp>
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

// Process holds the group list stable and the backend owns the task lock.
// Only a sealed filesystem image supplies the policy and target IDs. The
// resulting plan is a snapshot, never permission to activate credentials.
template<class Task>
int planForImage(const ExecCredentialBackend<Task>& backend, const Filesystem::ExecutableImage& image,
	const Filesystem::OperationCredentials& admitted, const std::vector<uint32_t>& groups,
	dtape_exec_credential_plan_t& output) noexcept {
	if (!image.source()) return -ESTALE;
	const auto& metadata = image.metadata();
	const auto policy = credentialPolicy(image.policy(), metadata);
	if (!policy) return -EOPNOTSUPP;
	dtape_exec_credential_plan_t plan{};
	if (int error = backend.prepare(metadata, *policy, plan)) return error;
	const auto& ids = plan.before;
	if (ids.real_uid != admitted.realUid || ids.effective_uid != admitted.effectiveUid ||
		ids.real_gid != admitted.realGid || ids.effective_gid != admitted.effectiveGid ||
		groups != admitted.supplementaryGroups) return -ESTALE;
	if (int error = executableCandidateStatus(image.policy(), metadata, plan)) return error;
	output = plan;
	return 0;
}
}
