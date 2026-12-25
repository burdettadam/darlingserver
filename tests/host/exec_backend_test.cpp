// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise the production task credential implementation with a pthread lock.
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/exec-credential-backend.hpp>
#include <optional>
#include <cstdlib>
using namespace DarlingServer;
const security_token_t KERNEL_SECURITY_TOKEN = {{0, 1}};
const audit_token_t KERNEL_AUDIT_TOKEN = {{0}};
extern "C" void dtape_sq_task_tokens_changed(dtape_task_t*) { std::abort(); }
static void check(bool ok) { if (!ok) std::abort(); }

int main() {
	struct Metadata { uint32_t uid, gid, mode; };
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
		check(!busy && busy.applySelected(selection, publish) == -EAGAIN && !publish);
		check(backend.applySelected(selection, publish) == -ESTALE && !publish);
		auto& plan = selection.credentialPlan.emplace();
		check(backend.prepare(Metadata{11,21,0755}, dtape_exec_credential_policy_ordinary, plan) == 0);
		++task.credentials.saved_gid;
		check(backend.applySelected(selection, publish) == -ESTALE && !publish);
		check(task.credentials.saved_uid == 13 && task.credentials.saved_gid == 24);
		--task.credentials.saved_gid;
		check(backend.applySelected(selection, publish) == 0 && publish);
		check(task.credentials.saved_uid == 12 && task.credentials.saved_gid == 22);
		check(task.credentials.real_uid == 11 && task.credentials.real_gid == 21);
	}
	check(pthread_mutex_destroy(&task.xnu_task.lock) == 0);
}
