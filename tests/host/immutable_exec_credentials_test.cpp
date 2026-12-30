// SPDX-License-Identifier: GPL-3.0-or-later
// Native Composefs fixture. Link this TU and task-credentials.c with the
// credentials-stubs task container. Pass each image directly from the installed
// generation after coordinator privilege drop. No guest task or grant is faked.
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/exec-admission.hpp>
#include <darlingserver/exec-credential-commit.hpp>
#include <cstdlib>
#include <unistd.h>

using namespace DarlingServer;
const security_token_t KERNEL_SECURITY_TOKEN = {{0, 1}};
const audit_token_t KERNEL_AUDIT_TOKEN = {{0}};
extern "C" void dtape_sq_task_tokens_changed(dtape_task_t*) { std::abort(); }

int checkImmutableExecCredentials(const Filesystem::ExecutableImage& image, bool restricted) {
	const auto uid = geteuid(), gid = getegid();
	if (!uid || !gid) return 1;
	Filesystem::OperationCredentials caller{501, 501, 20, 20, {}, 0022};
	dtape_task_t task{};
	if (pthread_mutex_init(&task.xnu_task.lock, nullptr)) return 2;
	task.credentials = {501, 501, 502, 20, 20, 21};
	task.credentials_tainted = true;
	task.xnu_task.sec_token = {{501, 20}};
	task.xnu_task.audit_token = {{0, 501, 20, 501, 20}};
	const auto original = task.credentials;
	dtape_exec_credential_plan_t plan{};
	{
		ExecCredentialBackend backend(&task);
		if (ExecImageAuthority::planForImage(backend, image, caller, {}, plan) ||
			!dtape_exec_baseline_matches(&plan, &original, true)) return 3;
		dtape_exec_credential_plan_t rejected{};
		if (ExecImageAuthority::planForImage(backend, image, caller, {4}, rejected) != -ESTALE) return 4;
		for (auto field : {&caller.realUid, &caller.effectiveUid, &caller.realGid, &caller.effectiveGid}) {
			++*field;
			if (ExecImageAuthority::planForImage(backend, image, caller, {}, rejected) != -ESTALE) return 5;
			--*field;
		}
		ExecCredentialBackend busy(&task);
		if (ExecImageAuthority::planForImage(busy, image, caller, {}, rejected) != -EAGAIN ||
			rejected.before.real_uid || rejected.executable_mode) return 6;
	}
	auto admission = ExecAdmission::prepareForImage(1, 1, image.policy(), image.metadata(), plan);
	if (!admission || admission->disposition() != (restricted ?
		dserver_exec_startup_restricted : dserver_exec_startup_ordinary_restore)) return 7;
	ExecCredentialCommit commit;
	bool retired = false;
	const std::optional<dtape_exec_credential_plan_t> selected(plan);
	int status = commit.selected(&task, selected, [&] {
		return admission->status(1, 1, *selected, admission->disposition());
	}, [&] { retired = true; });
	// Ordinary exec records saved IDs. A restricted plan without supervisor
	// evidence must leave every ID, token and retirement decision unchanged.
	const dtape_credentials_t ordinary{501, 501, 501, 20, 20, 20};
	if (status != (restricted ? -EOPNOTSUPP : 0) || retired == restricted ||
		commit.finished() != retired || commit.needsPublication() ||
		!dtape_credentials_equal(&task.credentials, restricted ? &original : &ordinary) ||
		task.xnu_task.sec_token.val[0] != 501 || task.xnu_task.sec_token.val[1] != 20 ||
		!task.credentials_tainted || geteuid() != uid || getegid() != gid) return 8;
	return pthread_mutex_destroy(&task.xnu_task.lock) ? 9 : 0;
}
