// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise the production task credential implementation with a pthread lock.
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/exec-transaction.hpp>
#include <optional>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
using namespace DarlingServer;
const security_token_t KERNEL_SECURITY_TOKEN = {{0, 1}};
const audit_token_t KERNEL_AUDIT_TOKEN = {{0}};
static dtape_task_t* expected;
static unsigned notifications;
extern "C" void dtape_sq_task_tokens_changed(dtape_task_t* task) {
	if (task != expected || pthread_mutex_trylock(&task->xnu_task.lock) != 0) std::abort();
	++notifications;
	pthread_mutex_unlock(&task->xnu_task.lock);
}
static void check(bool ok) { if (!ok) std::abort(); }

struct Metadata { uint32_t uid, gid, mode; };

static void checkTransition(Metadata executable, uint32_t effectiveUid, uint32_t effectiveGid) {
	notifications = 0;
	const auto hostUid = geteuid();
	const auto hostGid = getegid();
	struct Selection { std::optional<dtape_exec_credential_plan_t> credentialPlan; };
	dtape_task_t task{};
	check(pthread_mutex_init(&task.xnu_task.lock, nullptr) == 0);
	task.credentials = {11, 12, 13, 21, 22, 23};
	Selection selection;
	bool publish = true;
	{
		ExecCredentialBackend backend(&task);
		check(bool(backend));
		ExecCredentialBackend busy(&task);
		check(busy.recordOrdinaryExec() == -EAGAIN);
		check(!busy && busy.applyPlan(selection.credentialPlan, publish) == -EAGAIN && !publish);
		check(backend.applyPlan(selection.credentialPlan, publish) == -ESTALE && !publish);
		auto& plan = selection.credentialPlan.emplace();
		check(backend.prepare(Metadata{11,21,0755}, dtape_exec_credential_policy_ordinary, plan) == 0);
		++task.credentials.saved_gid;
		check(backend.applyPlan(selection.credentialPlan, publish) == -ESTALE && !publish);
		check(task.credentials.saved_uid == 13 && task.credentials.saved_gid == 24);
		--task.credentials.saved_gid;
		check(backend.applyPlan(selection.credentialPlan, publish) == 0 && publish);
		check(task.credentials.saved_uid == 12 && task.credentials.saved_gid == 22);
		check(task.credentials.real_uid == 11 && task.credentials.real_gid == 21);
	}
	// Exercise real guest task mutation and token notification. Descriptor
	// provenance and admission here are controlled test decisions.
	struct Plan { int verifySourceFlags() const { return 0; } };
	struct Confirmation {};
	struct Supervisor {
		ExecActivation::Gate gate;
		int verify(const ExecActivation& activation, const std::shared_ptr<const Plan>& plan) const {
			return activation.owns(gate) && plan ? 0 : -ESTALE;
		}
	};
	struct Prepared : Selection {
		std::shared_ptr<const Metadata> executable;
		std::shared_ptr<const int> image = std::make_shared<int>(1);
		std::shared_ptr<BlockingCancellationDomain> blockingDomain = std::make_shared<BlockingCancellationDomain>();
		std::shared_ptr<const Plan> standardPlan = std::make_shared<Plan>();
		std::shared_ptr<const Confirmation> standardConfirmation = std::make_shared<Confirmation>();
		std::shared_ptr<const Supervisor> supervisor = std::make_shared<Supervisor>();
	};
	auto prepared = std::make_shared<Prepared>();
	prepared->executable = std::make_shared<const Metadata>(executable);
	auto image = std::make_shared<BlockingCancellationDomain>();
	auto session = std::make_shared<int>(1);
	{
		ExecCredentialBackend backend(&task);
		check(backend.prepare(*prepared->executable, dtape_exec_credential_policy_trusted_set_id,
			prepared->credentialPlan.emplace()) == 0);
	}
	ExecTransaction<int, Prepared, Plan> tx;
	const auto admitted = prepared->credentialPlan;
	prepared->credentialPlan.reset();
	check(tx.admit(true, session, prepared, {}, image) == -ESTALE);
	prepared->credentialPlan = admitted;
	check(tx.admit(true, session, prepared, {}, image) == 0 && tx.verifySources() == 0);
	// Replacing the optional value leaves the PreparedExec and all descriptor
	// owners intact. Even another valid plan for this task is a different image.
	auto never = [] { std::abort(); };
	auto rejectReplacement = [&](auto change) {
		auto replacement = admitted;
		change(*replacement);
		prepared->credentialPlan = replacement;
		check(tx.admit(true, session, prepared, {}, image) == -ESTALE);
		check(tx.commit(&task, [] { std::abort(); return 0; }, never) == -ESTALE);
		prepared->credentialPlan = admitted;
		check(tx.admit(true, session, prepared, {}, image) == 0);
		check(tx.commit(&task, [&] {
			prepared->credentialPlan = replacement;
			return 0;
		}, never) == -ESTALE);
		check(dtape_exec_baseline_matches(&*admitted, &task.credentials, task.credentials_tainted));
		check(!notifications && !tx.needsPublication());
		prepared->credentialPlan = admitted;
	};
	rejectReplacement([](auto& p) { ++p.executable_uid; });
	rejectReplacement([](auto& p) { ++p.executable_gid; });
	rejectReplacement([](auto& p) { p.executable_mode ^= 0010; });
	rejectReplacement([](auto& p) { p.policy = dtape_exec_credential_policy_ordinary; });
	rejectReplacement([](auto& p) { ++p.before.real_uid; });
	rejectReplacement([](auto& p) { ++p.before.effective_uid; });
	rejectReplacement([](auto& p) { ++p.before.saved_uid; });
	rejectReplacement([](auto& p) { ++p.before.real_gid; });
	rejectReplacement([](auto& p) { ++p.before.effective_gid; });
	rejectReplacement([](auto& p) { ++p.before.saved_gid; });
	rejectReplacement([](auto& p) { p.before_tainted = !p.before_tainted; });
	check(tx.commit(&task, [] { return -EPERM; }, [] { std::abort(); }) == -EPERM);
	check(task.credentials.effective_uid == 12 && !tx.needsPublication() && !notifications);
	const auto security = task.xnu_task.sec_token;
	const auto audit = task.xnu_task.audit_token;
	auto refuseChangedOwner = [&](auto& owner, auto replacement) {
		auto original = owner;
		owner = replacement;
		check(tx.admit(true, session, prepared, {}, image) == -ESTALE);
		check(tx.commit(&task, [] { std::abort(); return 0; }, never) == -ESTALE);
		owner = original;
		check(tx.admit(true, session, prepared, {}, image) == 0);
		check(tx.commit(&task, [&] { owner = replacement; return 0; }, never) == -ESTALE);
		check(dtape_exec_baseline_matches(&*admitted, &task.credentials, task.credentials_tainted));
		check(!std::memcmp(security.val, task.xnu_task.sec_token.val, sizeof(security.val)) &&
			!std::memcmp(audit.val, task.xnu_task.audit_token.val, sizeof(audit.val)));
		check(!tx.needsPublication() && !notifications);
		owner = original;
	};
	// Equal metadata and even an equal raw pointer cannot stand in for
	// the original immutable executable and its sealed payload owner.
	refuseChangedOwner(prepared->executable, std::make_shared<const Metadata>(executable));
	refuseChangedOwner(prepared->executable, std::shared_ptr<const Metadata>(session, prepared->executable.get()));
	refuseChangedOwner(prepared->image, std::make_shared<const int>(1));
	refuseChangedOwner(prepared->image, std::shared_ptr<const int>(session, prepared->image.get()));
	refuseChangedOwner(prepared->standardPlan, std::make_shared<Plan>());
	refuseChangedOwner(prepared->standardConfirmation, nullptr);
	refuseChangedOwner(prepared->standardConfirmation, std::make_shared<Confirmation>());
	refuseChangedOwner(prepared->standardConfirmation,
		std::shared_ptr<const Confirmation>(session, prepared->standardConfirmation.get()));
	refuseChangedOwner(prepared->supervisor, std::make_shared<Supervisor>());
	refuseChangedOwner(prepared->blockingDomain, std::make_shared<BlockingCancellationDomain>());
	check(tx.commit(&task, [] { return 0; }, [] {}) == 0 && tx.needsPublication());
	check(task.credentials.real_uid == 11 && task.credentials.real_gid == 21 &&
		task.credentials.effective_uid == effectiveUid && task.credentials.saved_uid == effectiveUid &&
		task.credentials.effective_gid == effectiveGid && task.credentials.saved_gid == effectiveGid && task.credentials_tainted);
	check(task.xnu_task.sec_token.val[0] == effectiveUid && task.xnu_task.sec_token.val[1] == effectiveGid &&
		task.xnu_task.audit_token.val[1] == effectiveUid && task.xnu_task.audit_token.val[2] == effectiveGid &&
		task.xnu_task.audit_token.val[3] == 11 && task.xnu_task.audit_token.val[4] == 21);
	expected = &task;
	check(tx.publishCredentials(&task) == 0 && notifications == 1);
	check(tx.publishCredentials(&task) == -ESTALE && notifications == 1);
	tx.finishPublication();
	check(geteuid() == hostUid && getegid() == hostGid);
	expected = nullptr;
	check(pthread_mutex_destroy(&task.xnu_task.lock) == 0);
}

int main() {
	checkTransition({31,41,06755}, 31, 41);
	// A setuid-only guest image leaves both group IDs with the caller.
	checkTransition({0,0,04755}, 0, 22);
}
