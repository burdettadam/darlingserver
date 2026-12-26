// SPDX-License-Identifier: GPL-3.0-or-later
// Production DTAPE guest task transitions, independent of Process, the loader,
// sockets and filesystem authority. Only the admission outcome is supplied.
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/exec-credential-commit.hpp>
#include <cstdlib>

using namespace DarlingServer;
const security_token_t KERNEL_SECURITY_TOKEN = {{0, 1}};
const audit_token_t KERNEL_AUDIT_TOKEN = {{0}};

static void check(bool ok) { if (!ok) std::abort(); }
static ExecCredentialCommit* publishing;
extern "C" void dtape_sq_task_tokens_changed(dtape_task_t* task) {
	check(publishing && !publishing->ready() && !publishing->finished());
	check(pthread_mutex_trylock(&task->xnu_task.lock) == 0);
	check(pthread_mutex_unlock(&task->xnu_task.lock) == 0);
	check(publishing->publishCredentials(task) == -ESTALE);
	++task->notifications;
}

int main() {
	dtape_task_t task{}, other{};
	check(pthread_mutex_init(&task.xnu_task.lock, nullptr) == 0);
	task.credentials = {11,12,13,21,22,23};
	task.xnu_task.audit_token.val[5] = 93;
	auto never = [] { std::abort(); };
	auto denied = [] { return -EPERM; };
	auto allowed = [] { return 0; };
	unsigned retired = 0;
	auto retire = [&] {
		check(pthread_mutex_trylock(&task.xnu_task.lock) == EBUSY);
		++retired;
	};

	ExecCredentialCommit ordinary;
	check(ordinary.ordinary(&task, retire) == 0);
	check(ordinary.finished() && !ordinary.needsPublication() && retired == 1);
	check(task.credentials.saved_uid == 12 && task.credentials.saved_gid == 22);
	check(ordinary.ordinary(&task, never) == -ESTALE && !task.notifications);

	std::optional<dtape_exec_credential_plan_t> plan;
	ExecCredentialCommit transition;
	check(transition.selected(&task, plan, allowed, never) == -ESTALE);
	{
		struct Metadata { uint32_t uid, gid, mode; };
		ExecCredentialBackend backend(&task);
		check(backend.prepare(Metadata{31,41,06755}, dtape_exec_credential_policy_trusted_set_id,
			plan.emplace()) == 0);
		check(transition.selected(&task, plan, allowed, never) == -EAGAIN);
	}
	check(transition.selected(&task, plan, denied, never) == -EPERM);
	auto changed = plan;
	check(transition.selected(&task, changed, [&] { ++changed->executable_uid; return 0; }, never) == -ESTALE);
	changed = plan;
	check(transition.selected(&task, changed, [&] { changed.reset(); return 0; }, never) == -ESTALE);
	check(transition.selected(&task, changed, [&] { changed = plan; return 0; }, never) == -ESTALE);
	auto stale = plan;
	stale->before_tainted = !stale->before_tainted;
	check(transition.selected(&task, stale, allowed, never) == -ESTALE);
	stale = plan;
	++stale->before.saved_uid;
	check(transition.selected(&task, stale, allowed, never) == -ESTALE);
	stale = plan;
	stale->policy = dtape_exec_credential_policy_ordinary;
	check(transition.selected(&task, stale, allowed, never) == -ESTALE);
	check(transition.ready() && !transition.needsPublication() && !task.notifications);
	check(dtape_exec_baseline_matches(&*plan, &task.credentials, task.credentials_tainted));
	check(retired == 1 && transition.publishCredentials(&task) == -ESTALE);

	check(transition.selected(&task, plan, [&] {
		check(pthread_mutex_trylock(&task.xnu_task.lock) == EBUSY);
		check(transition.ordinary(&task, never) == -ESTALE);
		return 0;
	}, retire) == 0);
	check(retired == 2 && transition.needsPublication() && !transition.finished());
	const dtape_credentials_t expected{11,31,31,21,41,41};
	check(dtape_credentials_equal(&task.credentials, &expected) && task.credentials_tainted);
	check(task.xnu_task.sec_token.val[0] == 31 && task.xnu_task.sec_token.val[1] == 41);
	check(task.xnu_task.audit_token.val[1] == 31 && task.xnu_task.audit_token.val[2] == 41 &&
		task.xnu_task.audit_token.val[3] == 11 && task.xnu_task.audit_token.val[4] == 21 &&
		task.xnu_task.audit_token.val[5] == 93);
	check(transition.selected(&task, plan, allowed, never) == -ESTALE);
	check(transition.publishCredentials(&other) == -ESTALE && transition.needsPublication());
	publishing = &transition;
	check(transition.publishCredentials(&task) == 0 && transition.finished());
	publishing = nullptr;
	check(transition.publishCredentials(&task) == -ESTALE && task.notifications == 1);
	check(transition.ordinary(&task, never) == -ESTALE && retired == 2);
	check(pthread_mutex_destroy(&task.xnu_task.lock) == 0);
}
