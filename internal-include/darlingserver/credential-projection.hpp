#ifndef _DARLINGSERVER_CREDENTIAL_PROJECTION_HPP_
#define _DARLINGSERVER_CREDENTIAL_PROJECTION_HPP_

#include <darlingserver/duct-tape/credentials.h>
#include <darlingserver/rpc-supplement.h>
#include <algorithm>
#include <cstddef>
#include <vector>

namespace DarlingServer {
// The caller holds both the Process lock (fixing task selection and installed
// groups) and the selected task's credential lock. This is an allocation-free
// read, not a new source of authority. It never waits or publishes, and leaves
// all outputs unchanged on failure. Admission, liveness and retry checks remain
// with the caller; this projection does not include tokens, taint or image state.
inline bool copyCredentialProjectionLocked(dtape_task_t* task,
	const std::vector<uint32_t>& installedGroups, dtape_credentials_t& ids,
	uint32_t* groups, size_t capacity, size_t& groupCount) noexcept {
	if (installedGroups.size() > capacity) return false;
	dtape_credentials_t candidate{};
	bool publish = false;
	if (dtape_task_credentials_locked(task, dserver_credential_get, 0, 0,
		&candidate, &publish) != dtape_credential_success) return false;
	std::copy(installedGroups.begin(), installedGroups.end(), groups);
	ids = candidate;
	groupCount = installedGroups.size();
	return true;
}
}

#endif
