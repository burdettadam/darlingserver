// SPDX-License-Identifier: GPL-3.0-or-later
// Disposable VM only. This process checks its own label and exits.
// No result of this control is an execution credential.
#include <darlingserver/native-process-identity.hpp>
#include <darlingserver/native-proc-record.hpp>
#include <darlingserver/observed-apparmor.hpp>
#include <string>

using namespace DarlingServer;

static int checkLabel(bool initial) {
	char* label = nullptr;
	char* mode = nullptr;
	if (aa_getcon(&label, &mode) < 0 || !label) return 2;
	const std::string role = ObservedAppArmor::supervisorLabel;
	const bool match = initial ? !strcmp(label, "unconfined") :
		(label == role + "//&unconfined" || label == "unconfined//&" + role);
	free(label);
	return match ? 0 : 3;
}

int main(int argc, char** argv) {
	if (argc != 2) return 1;
	static char buffer[NativeProcessIdentity::statusCapacity];
	std::string_view status;
	if (NativeProc::readRecord("/proc/self/status", buffer, sizeof(buffer), status) ||
			NativeProcessIdentity::credentials(status, 1000, 1000, std::array<gid_t, 1>{1000})) return 1;
	const std::string_view operation(argv[1]);
	if (operation == "after") return checkLabel(false);
	if (operation != "exec" && operation != "direct") return 1;
	if (int error = checkLabel(true)) return error;
	const auto role = ObservedAppArmor::supervisorLabel;
	if ((operation == "exec" ? aa_change_onexec(role) : aa_change_profile(role)) < 0)
		return errno == EPERM || errno == EACCES ? 0 : 4;
	if (operation == "direct") return checkLabel(false);
	execl("/usr/bin/check-role", "check-role", "after", (char*)nullptr);
	return 5;
}
