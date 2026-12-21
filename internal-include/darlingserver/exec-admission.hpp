// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef DARLINGSERVER_EXEC_ADMISSION_HPP
#define DARLINGSERVER_EXEC_ADMISSION_HPP

#include <darlingserver/duct-tape/credentials.h>
#include <darlingserver/exec-startup.h>
#include <darlingserver/filesystem-authority.hpp>
#include <cerrno>
#include <cstdint>
#include <limits>
#include <optional>

namespace DarlingServer {

// Requirements accompany the exact PreparedExec owner. They do not grant
// executable authority, prove native descriptor positions, or retire observers.
class ExecAdmission final {
public:
	enum class Observers { PreserveExisting, ResetBeforeCredentials };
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

	static bool sameCredentials(const dtape_exec_credential_plan_t& a,
		const dtape_exec_credential_plan_t& b) noexcept {
		return dtape_credentials_equal(&a.before, &b.before) &&
			a.before_tainted == b.before_tainted && a.executable_uid == b.executable_uid &&
			a.executable_gid == b.executable_gid && a.executable_mode == b.executable_mode && a.policy == b.policy;
	}

public:
	// Both startup and completion must match the exact selected ordinary image.
	// A retained credential plan alone does not establish executable privilege.
	static int ordinaryExecutableStatus(Filesystem::ExecutablePrivilegePolicy policy,
		const Filesystem::Records::Metadata& metadata,
		const dtape_exec_credential_plan_t& plan) noexcept {
		if (policy != Filesystem::ExecutablePrivilegePolicy::OrdinaryOnly ||
			(metadata.mode & 06000) || plan.policy != dtape_exec_credential_policy_ordinary)
			return -EOPNOTSUPP;
		if (plan.executable_uid != metadata.uid || plan.executable_gid != metadata.gid ||
			plan.executable_mode != metadata.mode) return -ESTALE;
		return 0;
	}

	static std::optional<ExecAdmission> prepare(uint64_t processIdentity, uint64_t attempt,
		const dtape_exec_credential_plan_t& credentials) noexcept {
		constexpr auto reserved = std::numeric_limits<uint32_t>::max();
		const auto& before = credentials.before;
		// The reserved all-ones ID cannot be a published guest identity.
		// Keep high unsigned (nonreserved) IDs valid.
		if (!processIdentity || !attempt ||
			before.real_uid == reserved || before.effective_uid == reserved || before.saved_uid == reserved ||
			before.real_gid == reserved || before.effective_gid == reserved || before.saved_gid == reserved ||
			credentials.executable_uid == reserved || credentials.executable_gid == reserved ||
			(credentials.executable_mode & ~UINT32_C(07777))) return std::nullopt;
		switch (credentials.policy) {
			case dtape_exec_credential_policy_ordinary:
				if (credentials.executable_mode & 06000) return std::nullopt;
				// Ordinary completion preserves its existing saved-ID/taint
				// behavior. This plan does not infer a clean credential reset.
				return ExecAdmission(processIdentity, attempt, credentials, Observers::PreserveExisting,
					StandardDescriptors::PreserveExisting, dserver_exec_startup_ordinary_restore);
			case dtape_exec_credential_policy_trusted_set_id:
				// A restricted set-ID disposition is meaningful only when the
				// authority-selected executable actually carries set-ID metadata.
				// This does not issue either native retirement guarantee.
				if (!(credentials.executable_mode & 06000)) return std::nullopt;
				return ExecAdmission(processIdentity, attempt, credentials, Observers::ResetBeforeCredentials,
					StandardDescriptors::AuthoritativeSlots, dserver_exec_startup_restricted);
			default: return std::nullopt;
		}
	}

	Observers observers() const noexcept { return _observers; }
	StandardDescriptors standardDescriptors() const noexcept { return _standardDescriptors; }
	uint32_t disposition() const noexcept { return _disposition; }

	int status(uint64_t processIdentity, uint64_t attempt,
		const dtape_exec_credential_plan_t& credentials, uint32_t disposition) const noexcept {
		if (_processIdentity != processIdentity || _attempt != attempt || !sameCredentials(_credentials, credentials))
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
