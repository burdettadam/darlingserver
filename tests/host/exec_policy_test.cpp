// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/exec-admission.hpp>
#include <cstdlib>
using namespace DarlingServer;
static void check(bool ok) { if (!ok) std::abort(); }

int main() {
	using Policy = Filesystem::ExecutablePrivilegePolicy;
	for (const unsigned flags : {0u, 02000u, 04000u, 06000u}) {
		const auto mode = static_cast<uint16_t>(flags | 0755);
		const Filesystem::Records::Metadata image{Filesystem::Records::Kind::Regular, 0, 1, mode, 1};
		const auto policy = flags ? Policy::RestrictedCandidate : Policy::OrdinaryOnly;
		const auto other = flags ? Policy::OrdinaryOnly : Policy::RestrictedCandidate;
		const dtape_exec_credential_plan_t plan{{501,501,501,20,20,20}, 0, 1, mode, flags ?
			dtape_exec_credential_policy_trusted_set_id : dtape_exec_credential_policy_ordinary, false};
		check(!ExecAdmission::prepareForImage(1, 2, other, image, plan));
		auto selection = ExecAdmission::prepareForImage(1, 2, policy, image, plan);
		check(bool(selection));
		auto disposition = selection->disposition();
		check(selection->status(1, 3, plan, disposition) == -ESTALE);
		auto changed = plan;
		++changed.before.saved_uid;
		check(selection->status(1, 2, changed, disposition) == -ESTALE);
		check(selection->status(1, 2, plan, disposition) == (flags ? -EOPNOTSUPP : 0));
		check(ExecObservers::tracerStatus(selection->observers(), true) == (flags ? -EPERM : 0));
		check(ExecObservers::retirementStatus(plan.policy, false) == (flags ? -EPROTO : 0));
		check(ExecObservers::retirementStatus(plan.policy, true) == 0);
		check(ExecObservers::permitsAttach(plan) == !flags);
		for (uint32_t unknown : {2u, 91u, UINT32_MAX}) {
			auto invalid = plan;
			invalid.policy = static_cast<dtape_exec_credential_policy_t>(unknown);
			check(!ExecAdmission::prepare(1, 2, invalid));
			check(!ExecAdmission::prepareForImage(1, 2, policy, image, invalid));
			check(ExecAdmission::ordinaryExecutableStatus(policy, image, invalid) == -EOPNOTSUPP);
			check(selection->status(1, 2, invalid, disposition) == -ESTALE);
		}
	}
}
