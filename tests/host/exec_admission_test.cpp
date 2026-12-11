// SPDX-License-Identifier: GPL-3.0-or-later
// Real admission policy and shared Process phase gate, with bounded owner-state
// fixtures. No selected authority, native slot observation, or IPC reset is
// manufactured or qualified by these controls.
#include <darlingserver/exec-admission.hpp>
#include <darlingserver/exec-standard-descriptors.hpp>
#include <darlingserver/filesystem-process-state.hpp>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <optional>

namespace DarlingServer {
class Process {
public:
	using ExecAttemptID = uint64_t;
	struct ExecStartup {
		std::optional<ExecAdmission> admission;
		std::shared_ptr<const Filesystem::ExecStandardDescriptors> standardDescriptors;
		uint32_t version = DSERVER_EXEC_STARTUP_CONTRACT_VERSION;
		uint32_t disposition = dserver_exec_startup_ordinary_restore;
	};
	struct PreparedExec {
		std::optional<dtape_exec_credential_plan_t> credentialPlan;
		std::shared_ptr<ExecStartup> startup;
		std::shared_ptr<Filesystem::ProcessState> session;
		ExecAttemptID attempt = 3, imageSequence = 2;
	};
	uint64_t eternalID() const { return 17; }
	int _selectedExecStartupStatusLocked(const PreparedExec& selected) const;

	// Only binding data is supplied. The actual descriptor classifier is
	// tested by the filesystem fixture; this creates no native authority.
	static std::shared_ptr<Filesystem::ProcessState> session(uint64_t attachment) {
		auto result = std::make_shared<Filesystem::ProcessState>();
		result->attachment = attachment;
		return result;
	}
	static std::shared_ptr<const Filesystem::ExecStandardDescriptors> snapshot(
		const std::shared_ptr<Filesystem::ProcessState>& session, uint64_t process,
		uint64_t attachment, uint64_t image, uint64_t attempt) {
		auto result = std::make_shared<Filesystem::ExecStandardDescriptors>();
		result->_session = session;
		result->_process = process;
		result->_attachment = attachment;
		result->_image = image;
		result->_attempt = attempt;
		return result;
	}
};
}

#include EXEC_ADMISSION_PROCESS_GATE

using namespace DarlingServer;
static unsigned checks = 0;
static void check(bool condition, const char* label) {
	++checks;
	if (!condition) { std::fprintf(stderr, "FAIL: %s\n", label); std::exit(1); }
}
static dtape_exec_credential_plan_t ordinaryPlan() {
	return {{501, 502, 503, 504, 505, 506}, 501, 502, 0755,
		dtape_exec_credential_policy_ordinary, true};
}

int main() {
	const auto plan = ordinaryPlan();
	auto admission = ExecAdmission::prepare(17, 3, plan);
	check(bool(admission), "ordinary admission preserves distinct IDs and existing taint");
	check(admission->observers() == ExecAdmission::Observers::PreserveExisting &&
		admission->standardDescriptors() == ExecAdmission::StandardDescriptors::PreserveExisting &&
		admission->status(17, 3, plan, dserver_exec_startup_ordinary_restore) == 0,
		"ordinary requirements do not claim observer or standard-slot reset");
	check(admission->status(18, 3, plan, admission->disposition()) == -ESTALE &&
		admission->status(17, 4, plan, admission->disposition()) == -ESTALE,
		"admission cannot move between Processes or attempts");
	check(admission->status(17, 3, plan, dserver_exec_startup_restricted) == -EPROTO,
		"reply disposition cannot substitute a restricted policy");
	uint32_t dtape_credentials_t::* const ids[] = {&dtape_credentials_t::real_uid,
		&dtape_credentials_t::effective_uid, &dtape_credentials_t::saved_uid,
		&dtape_credentials_t::real_gid, &dtape_credentials_t::effective_gid, &dtape_credentials_t::saved_gid};
	for (auto field : ids) {
		auto changed = plan;
		changed.before.*field ^= 1;
		check(admission->status(17, 3, changed, admission->disposition()) == -ESTALE,
			"each credential baseline member is fixed by admission");
	}
	for (unsigned field = 0; field < 5; ++field) {
		auto changed = plan;
		switch (field) {
			case 0: changed.before_tainted = false; break;
			case 1: ++changed.executable_uid; break;
			case 2: ++changed.executable_gid; break;
			case 3: changed.executable_mode ^= 0010; break;
			default: changed.policy = dtape_exec_credential_policy_trusted_set_id; break;
		}
		check(admission->status(17, 3, changed, admission->disposition()) == -ESTALE,
			"taint, metadata and policy cannot change after admission");
	}
	check(!ExecAdmission::prepare(0, 3, plan) && !ExecAdmission::prepare(17, 0, plan),
		"zero identity and attempt cannot create an admission");
	for (unsigned field = 0; field < 5; ++field) {
		auto invalid = plan;
		switch (field) {
			case 0: invalid.executable_uid = UINT32_MAX; break;
			case 1: invalid.executable_gid = UINT32_MAX; break;
			case 2: invalid.executable_mode |= 010000; break;
			case 3: invalid.executable_mode |= 04000; break;
			default: invalid.policy = static_cast<dtape_exec_credential_policy_t>(91); break;
		}
		check(!ExecAdmission::prepare(17, 3, invalid), "unsupported metadata or policy is not admitted");
	}
	auto restrictedPlan = plan;
	restrictedPlan.policy = dtape_exec_credential_policy_trusted_set_id;
	restrictedPlan.executable_mode |= 04000;
	auto restricted = ExecAdmission::prepare(17, 3, restrictedPlan);
	check(restricted && restricted->observers() == ExecAdmission::Observers::ResetBeforeCredentials &&
		restricted->standardDescriptors() == ExecAdmission::StandardDescriptors::AuthoritativeSlots &&
		restricted->status(17, 3, restrictedPlan, dserver_exec_startup_restricted) == -EOPNOTSUPP,
		"a trusted-policy plan names missing requirements without activating them");

	Process process;
	Process::PreparedExec selected;
	selected.session = Process::session(11);
	selected.credentialPlan = plan;
	check(process._selectedExecStartupStatusLocked(selected) == -EPROTO, "Bind must publish a startup owner");
	selected.startup = std::make_shared<Process::ExecStartup>();
	selected.startup->admission = admission;
	check(process._selectedExecStartupStatusLocked(selected) == -EPROTO, "admission needs its Bind snapshot");
	selected.startup->standardDescriptors = Process::snapshot(selected.session, 17, 11, 2, 3);
	check(process._selectedExecStartupStatusLocked(selected) == 0, "the exact ordinary phase owner is accepted");
	for (unsigned field = 0; field < 5; ++field) {
		selected.startup->standardDescriptors = Process::snapshot(field == 0 ? Process::session(11) : selected.session,
			field == 1 ? 18 : 17, field == 2 ? 12 : 11, field == 3 ? 3 : 2, field == 4 ? 4 : 3);
		check(process._selectedExecStartupStatusLocked(selected) == -ESTALE,
			"Bind snapshot must join session, Process, attachment, image and attempt");
	}
	selected.startup->standardDescriptors = Process::snapshot(selected.session, 17, 11, 2, 3);
	selected.startup->version = DSERVER_EXEC_STARTUP_CONTRACT_VERSION + 1;
	check(process._selectedExecStartupStatusLocked(selected) == -EPROTO, "contract mismatch stays closed");
	selected.startup->version = DSERVER_EXEC_STARTUP_CONTRACT_VERSION;
	selected.startup->admission.reset();
	check(process._selectedExecStartupStatusLocked(selected) == -EPROTO, "a snapshot cannot replace admission");
	selected.startup->admission = admission;
	selected.credentialPlan->before_tainted = false;
	check(process._selectedExecStartupStatusLocked(selected) == -ESTALE, "phase gate detects changed credential plan");
	selected.credentialPlan = restrictedPlan;
	selected.startup->admission = restricted;
	selected.startup->disposition = dserver_exec_startup_restricted;
	check(process._selectedExecStartupStatusLocked(selected) == -EOPNOTSUPP,
		"a matching standard snapshot does not satisfy restricted observer requirements");
	std::printf("PASS exec_admission %u controls (no native execution or restricted qualification)\n", checks);
	return 0;
}
