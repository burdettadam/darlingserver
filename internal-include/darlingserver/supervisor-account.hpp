// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/startup-composefs-selection.hpp>
#include <cerrno>
#include <grp.h>
#include <pwd.h>

namespace DarlingServer::SupervisorService {
// NSS may block. Resolve once before readiness, never on the event thread
// while a request is pending. Reload account changes by restarting the unit.
// This snapshot is a refusal check only. Never install credentials from it.
inline int resolveLauncherGroups(const StartupComposefsSelection& expected,
		std::vector<gid_t>& output) try {
	if (!output.empty()) return -EBUSY;
	if (!StartupComposefsSelection::validInvokingIds(expected.launcherUid, expected.launcherGid)) return -EINVAL;
	std::vector<char> storage(4096);
	struct passwd entry{}, *account = nullptr;
	for (;;) {
		const int error = getpwuid_r(expected.launcherUid, &entry, storage.data(), storage.size(), &account);
		if (!error) break;
		if (error != ERANGE || storage.size() >= 1024 * 1024) return -error;
		storage.resize(storage.size() * 2);
	}
	if (!account || !account->pw_name || !*account->pw_name) return -ENOENT;
	if (!expected.matchesLauncher(account->pw_uid, account->pw_gid)) return -ESTALE;

	std::vector<gid_t> groups(16);
	int count = groups.size();
	for (int attempt = 0; ; ++attempt) {
		const int result = getgrouplist(account->pw_name, account->pw_gid, groups.data(), &count);
		if (count <= 0 || count > StartupComposefsSelection::maxGroups) return -E2BIG;
		if (result >= 0) {
			if (result != count || size_t(count) > groups.size()) return -EIO;
			break;
		}
		if (size_t(count) <= groups.size()) return -EIO;
		if (attempt) return -EAGAIN;
		groups.resize(count);
	}
	groups.resize(count);
	std::sort(groups.begin(), groups.end());
	if (!StartupComposefsSelection::validGroups(groups) ||
			!std::binary_search(groups.begin(), groups.end(), account->pw_gid)) return -EINVAL;
	output = std::move(groups);
	return 0;
} catch (const std::bad_alloc&) { return -ENOMEM; }
}
