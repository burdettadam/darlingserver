// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef DARLINGSERVER_EXEC_ADMISSION_HPP
#define DARLINGSERVER_EXEC_ADMISSION_HPP

#include <darlingserver/exec-image-authority.hpp>
#include <darlingserver/exec-observers.hpp>
#include <darlingserver/exec-startup.h>
#include <cerrno>
#include <cstdint>
#include <optional>

namespace DarlingServer {

// Requirements accompany the exact PreparedExec owner. They do not grant
// executable authority, prove native descriptor positions, or retire observers.
class ExecAdmission final {
public:
	using Observers = ExecObservers::Requirement;
	enum class StandardDescriptors { PreserveExisting, AuthoritativeSlots };

private:
	uint64_t _processIdentity, _attempt;
	dtape_exec_credential_plan_t _credentials;
	struct Requirements {
		Observers observers;
		StandardDescriptors descriptors;
		uint32_t disposition;

		int activationStatus() const noexcept {
			// A replacement alone proves neither observer reset nor slot authority.
			if (observers != Observers::PreserveExisting ||
				descriptors != StandardDescriptors::PreserveExisting) return -EOPNOTSUPP;
			return 0;
		}
	};
	Requirements _requirements;

	static std::optional<Requirements> requirements(dtape_exec_credential_policy_t policy) noexcept {
		switch (policy) {
			case dtape_exec_credential_policy_ordinary:
				return Requirements{Observers::PreserveExisting,
					StandardDescriptors::PreserveExisting, dserver_exec_startup_ordinary_restore};
			case dtape_exec_credential_policy_trusted_set_id:
				return Requirements{Observers::ResetBeforeCredentials,
					StandardDescriptors::AuthoritativeSlots, dserver_exec_startup_restricted};
			default: return std::nullopt;
		}
	}

	ExecAdmission(uint64_t processIdentity, uint64_t attempt,
		const dtape_exec_credential_plan_t& credentials, Requirements required):
		_processIdentity(processIdentity), _attempt(attempt), _credentials(credentials), _requirements(required) {}

public:
	// Production checkout and activation require ordinary executable authority.
	static int ordinaryExecutableStatus(Filesystem::ExecutablePrivilegePolicy policy,
		const Filesystem::Records::Metadata& metadata,
		const dtape_exec_credential_plan_t& plan) noexcept {
		const auto required = requirements(plan.policy);
		if (!required) return -EOPNOTSUPP;
		if (int error = required->activationStatus()) return error;
		return ExecImageAuthority::executableCandidateStatus(policy, metadata, plan);
	}

	static std::optional<ExecAdmission> prepare(uint64_t processIdentity, uint64_t attempt,
		const dtape_exec_credential_plan_t& credentials) noexcept {
		if (!processIdentity || !attempt || !ExecCredentials::validPlanInputs(credentials) ||
			!dtape_exec_policy_matches_mode(credentials.policy, credentials.executable_mode)) return std::nullopt;
		const auto required = requirements(credentials.policy);
		if (!required) return std::nullopt;
		return ExecAdmission(processIdentity, attempt, credentials, *required);
	}

	// Match the prepared image before selecting lifecycle requirements. The
	// subsequent status() check still refuses any unproven restricted entry.
	static std::optional<ExecAdmission> prepareForImage(uint64_t processIdentity, uint64_t attempt,
		Filesystem::ExecutablePrivilegePolicy policy, const Filesystem::Records::Metadata& metadata,
		const dtape_exec_credential_plan_t& credentials) noexcept {
		if (ExecImageAuthority::executableCandidateStatus(policy, metadata, credentials)) return std::nullopt;
		return prepare(processIdentity, attempt, credentials);
	}

	Observers observers() const noexcept { return _requirements.observers; }
	StandardDescriptors standardDescriptors() const noexcept { return _requirements.descriptors; }
	uint32_t disposition() const noexcept { return _requirements.disposition; }

	// A match binds a preparation receipt only. It never permits execution.
	int bindingStatus(uint64_t processIdentity, uint64_t attempt,
		const dtape_exec_credential_plan_t& credentials, uint32_t disposition) const noexcept {
		if (_processIdentity != processIdentity || _attempt != attempt || !ExecCredentials::sameCredentials(_credentials, credentials))
			return -ESTALE;
		if (_requirements.disposition != disposition) return -EPROTO;
		return 0;
	}

	int status(uint64_t processIdentity, uint64_t attempt,
		const dtape_exec_credential_plan_t& credentials, uint32_t disposition) const noexcept {
		if (int error = bindingStatus(processIdentity, attempt, credentials, disposition)) return error;
		return _requirements.activationStatus();
	}
};

} // namespace DarlingServer

#endif
