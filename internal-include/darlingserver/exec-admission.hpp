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
	Observers _observers;
	StandardDescriptors _standardDescriptors;
	uint32_t _disposition;

	ExecAdmission(uint64_t processIdentity, uint64_t attempt,
		const dtape_exec_credential_plan_t& credentials, Observers observers,
		StandardDescriptors standardDescriptors, uint32_t disposition):
		_processIdentity(processIdentity), _attempt(attempt), _credentials(credentials),
		_observers(observers), _standardDescriptors(standardDescriptors), _disposition(disposition) {}

public:
	// Both startup and completion still allow only ordinary activation.
	static int ordinaryExecutableStatus(Filesystem::ExecutablePrivilegePolicy policy,
		const Filesystem::Records::Metadata& metadata,
		const dtape_exec_credential_plan_t& plan) noexcept {
		if (policy != Filesystem::ExecutablePrivilegePolicy::OrdinaryOnly) return -EOPNOTSUPP;
		return ExecImageAuthority::executableCandidateStatus(policy, metadata, plan);
	}

	static std::optional<ExecAdmission> prepare(uint64_t processIdentity, uint64_t attempt,
		const dtape_exec_credential_plan_t& credentials) noexcept {
		if (!processIdentity || !attempt || !ExecCredentials::validPlanInputs(credentials) ||
			!dtape_exec_policy_matches_mode(credentials.policy, credentials.executable_mode)) return std::nullopt;
		switch (credentials.policy) {
			case dtape_exec_credential_policy_ordinary:
				// Ordinary completion preserves its existing saved-ID/taint
				// behavior. This plan does not infer a clean credential reset.
				return ExecAdmission(processIdentity, attempt, credentials, Observers::PreserveExisting,
					StandardDescriptors::PreserveExisting, dserver_exec_startup_ordinary_restore);
			case dtape_exec_credential_policy_trusted_set_id:
				return ExecAdmission(processIdentity, attempt, credentials, Observers::ResetBeforeCredentials,
					StandardDescriptors::AuthoritativeSlots, dserver_exec_startup_restricted);
			default: return std::nullopt;
		}
	}

	// Match the prepared image before selecting lifecycle requirements. The
	// subsequent status() check still refuses any unproven restricted entry.
	static std::optional<ExecAdmission> prepareForImage(uint64_t processIdentity, uint64_t attempt,
		Filesystem::ExecutablePrivilegePolicy policy, const Filesystem::Records::Metadata& metadata,
		const dtape_exec_credential_plan_t& credentials) noexcept {
		if (ExecImageAuthority::executableCandidateStatus(policy, metadata, credentials)) return std::nullopt;
		return prepare(processIdentity, attempt, credentials);
	}

	Observers observers() const noexcept { return _observers; }
	StandardDescriptors standardDescriptors() const noexcept { return _standardDescriptors; }
	uint32_t disposition() const noexcept { return _disposition; }

	int status(uint64_t processIdentity, uint64_t attempt,
		const dtape_exec_credential_plan_t& credentials, uint32_t disposition) const noexcept {
		if (_processIdentity != processIdentity || _attempt != attempt || !ExecCredentials::sameCredentials(_credentials, credentials))
			return -ESTALE;
		if (_disposition != disposition) return -EPROTO;
		// Replacing the task does not establish retirement of previous task
		// rights, exception observers, or the Process's tracer. No current
		// issuer supplies that transition or authoritative native std slots.
		if (_observers != Observers::PreserveExisting ||
			_standardDescriptors != StandardDescriptors::PreserveExisting) return -EOPNOTSUPP;
		return 0;
	}
};

} // namespace DarlingServer

#endif
