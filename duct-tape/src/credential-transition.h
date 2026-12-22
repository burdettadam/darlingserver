// Pure guest ID rules. The task adapter owns locking, taint and publication.
#pragma once
#include <darlingserver/duct-tape/credentials.h>
#include <darlingserver/rpc-supplement.h>

static dtape_credential_status_t apply_credential_pair(dtape_credentials_t* next, bool group,
	uint32_t requested_real, uint32_t requested_effective) {
	bool privileged = next->effective_uid == 0;
	uint32_t* real = group ? &next->real_gid : &next->real_uid;
	uint32_t* effective = group ? &next->effective_gid : &next->effective_uid;
	uint32_t* saved = group ? &next->saved_gid : &next->saved_uid;

	// Validate both operands against the original tuple before changing either.
	// A saved-only ID authorizes an effective transition, not a real-ID change.
	if (!privileged &&
		((requested_real != UINT32_MAX && requested_real != *real && requested_real != *effective) ||
		(requested_effective != UINT32_MAX && requested_effective != *real &&
		requested_effective != *effective && requested_effective != *saved))) {
		return dtape_credential_denied;
	}
	if (requested_real != UINT32_MAX) *real = requested_real;
	if (requested_effective != UINT32_MAX) *effective = requested_effective;
	// QUIRK: measured Darwin pairs can discard restoration of a previous saved
	// ID even for (-1,-1) or effective-to-real requests. Tier-2 public-API
	// observations: macOS 26.6.1 (25G76), Darwin 25.6.0, x86_64,
	// https://github.com/burdettadam/darling/actions/runs/46716686067/job/142890569124
	// Assigning the resulting effective ID for every successful pair is the
	// explicit development inference approved on 2026-12-03; other versions and
	// architectures are unqualified. Test: darlingserver_credential_pairs,
	// test_observed_pairs (independent restoration challenges). See
	// tests/credential-pairs.md for the evidence and conservative real-ID rule.
	*saved = *effective;
	return dtape_credential_success;
}

static inline dtape_credential_status_t dtape_credential_transition(
	const dtape_credentials_t* before, uint32_t operation, uint32_t first,
	uint32_t second, dtape_credentials_t* result) {
	dtape_credential_status_t status = dtape_credential_success;
	dtape_credentials_t next = *before;
	if (operation == dserver_credential_get) {
		if (first != 0 || second != 0) status = dtape_credential_invalid;
	} else if (operation == dserver_credential_setreuid || operation == dserver_credential_setregid) {
		status = apply_credential_pair(&next, operation == dserver_credential_setregid, first, second);
	} else if (operation < dserver_credential_setuid || operation > dserver_credential_setegid ||
		first == UINT32_MAX || second != 0) {
		status = dtape_credential_invalid;
	} else {
		bool group = operation == dserver_credential_setgid || operation == dserver_credential_setegid;
		bool effective_only = operation == dserver_credential_seteuid || operation == dserver_credential_setegid;
		bool privileged = next.effective_uid == 0;
		uint32_t* real = group ? &next.real_gid : &next.real_uid;
		uint32_t* effective = group ? &next.effective_gid : &next.effective_uid;
		uint32_t* saved = group ? &next.saved_gid : &next.saved_uid;

		// Apple's public setuid(2) contract permits committing the current
		// effective ID as well as a privileged transition. Effective-only calls
		// preserve real and saved IDs, allowing a temporary drop and restoration.
		if (!effective_only && (privileged || first == *effective)) {
			*real = *effective = *saved = first;
		} else if (privileged || first == *real || first == *effective || first == *saved) {
			*effective = first;
		} else {
			status = dtape_credential_denied;
		}
	}

	*result = status == dtape_credential_success ? next : *before;
	return status;
}

// Successful image completion records the resulting effective IDs as saved.
// This is only a value transformation: the caller still selects the policy,
// validates completion, preserves history and coordinates token publication.
static inline void record_exec_saved_ids(dtape_credentials_t* ids) {
	ids->saved_uid = ids->effective_uid;
	ids->saved_gid = ids->effective_gid;
}

