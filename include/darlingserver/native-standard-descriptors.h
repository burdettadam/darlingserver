// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef DARLINGSERVER_NATIVE_STANDARD_DESCRIPTORS_H
#define DARLINGSERVER_NATIVE_STANDARD_DESCRIPTORS_H

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/syscall.h>
#if defined(SYS_kcmp) && defined(SYS_gettid) && __has_include(<linux/kcmp.h>)
#include <linux/kcmp.h>
#endif

#define DSERVER_NATIVE_STANDARD_COUNT 3
#define DSERVER_NATIVE_STANDARD_MASK UINT32_C(7)

// Both loader installation and Server confirmation require the exact open
// file description. A second open of the same inode cannot satisfy this.
// The caller holds both references and serializes descriptor-table changes.
static inline int dserver_native_standard_verify_alias(int original, int received) {
#ifdef F_DUPFD_QUERY
	const int query = F_DUPFD_QUERY;
#else
	// Linux UAPI F_LINUX_SPECIFIC_BASE + 3 for older libc headers.
	const int query = 1027;
#endif
	int result;
	do { result = fcntl(original, query, received); } while (result < 0 && errno == EINTR);
	if (result == 1) return 0;
	if (result == 0) return -ESTALE;
	// Callers use ESTALE as proof of distinct descriptions. Never report
	// a failed comparison as a successful negative observation.
	if (result > 0 || errno == ESTALE) return -EIO;
	if (errno != EINVAL) return -errno;
#if defined(SYS_kcmp) && defined(SYS_gettid) && __has_include(<linux/kcmp.h>)
	// Older Linux kernels lack F_DUPFD_QUERY. Compare only our two held
	// references in the calling thread's table, even if it is unshared.
	const long tid = syscall(SYS_gettid);
	if (tid <= 0) return -EIO;
	long order;
	do {
		order = syscall(SYS_kcmp, tid, tid, KCMP_FILE, (unsigned long)original, (unsigned long)received);
	} while (order < 0 && errno == EINTR);
	if (order == 0) return 0;
	if (order >= 1 && order <= 3) return -ESTALE;
	if (order > 0 || errno == ESTALE) return -EIO;
	return errno == ENOSYS ? -EOPNOTSUPP : -errno;
#else
	return -EOPNOTSUPP;
#endif
}

// This native-only helper executes an already-authorized fixed-slot plan. It
// opens no pathname and does not establish descriptor or credential authority.
// The validator must inspect, rather than mutate or close, its borrowed input.
// The caller must serialize native descriptor-table changes throughout this
// operation. Metadata checks and dup2 do not establish that quiescence.
typedef int (*dserver_native_standard_validator)(int descriptor, unsigned slot, void* context);

static inline void dserver_native_standard_discard_owned(int owned[DSERVER_NATIVE_STANDARD_COUNT]) {
	if (!owned) return;
	for (unsigned index = 0; index < DSERVER_NATIVE_STANDARD_COUNT; ++index) {
		const int descriptor = owned[index];
		owned[index] = -1;
		if (descriptor < 0) continue;
		// Invalid duplicate ownership must not close a subsequently reused FD.
		for (unsigned later = index + 1; later < DSERVER_NATIVE_STANDARD_COUNT; ++later)
			if (owned[later] == descriptor) owned[later] = -1;
		// Linux has already retired the descriptor if close reports EINTR.
		close(descriptor);
	}
}

// Consume every supplied owner on every return, replacing array entries with
// -1. Selected entries must contain distinct owned references; unselected
// entries must be -1. Received rights may occupy formerly closed 0/1/2.
// The caller must reject borrowed or predecessor-owned references: ownership
// is a precondition, not something native metadata or a slot label can prove.
// Relocate every selected input above those slots and validate the complete
// plan before the first dup2. Preparation failure leaves predecessor slots
// unchanged (formerly closed slots occupied by incoming rights close again).
//
// Successful dup2 clears CLOEXEC on exactly the selected standard aliases.
// A failure after installation starts can leave a partially applied plan:
// that caller must terminate the startup, not resume the predecessor image.
static inline int dserver_native_standard_install_owned(
	int owned[DSERVER_NATIVE_STANDARD_COUNT], uint32_t mask,
	dserver_native_standard_validator validate, void* context) {
	int prepared[DSERVER_NATIVE_STANDARD_COUNT] = { -1, -1, -1 };
	int error = 0;
	if (!owned) return -EINVAL;
	if ((mask & ~DSERVER_NATIVE_STANDARD_MASK) || (mask && !validate)) {
		error = -EINVAL;
		goto done;
	}
	for (unsigned index = 0; index < DSERVER_NATIVE_STANDARD_COUNT; ++index) {
		if ((mask & (UINT32_C(1) << index)) ? owned[index] < 0 : owned[index] != -1) {
			error = -EINVAL;
			goto done;
		}
		if (owned[index] < 0) continue;
		for (unsigned earlier = 0; earlier < index; ++earlier) {
			if (owned[earlier] == owned[index]) {
				error = -EINVAL;
				goto done;
			}
		}
		// Validate all numeric inputs before allocating any duplicate, so an
		// invalid later number cannot become valid through our own allocation.
		int flags;
		do { flags = fcntl(owned[index], F_GETFD); } while (flags < 0 && errno == EINTR);
		if (flags < 0) {
			error = -errno;
			goto done;
		}
	}
	for (unsigned index = 0; index < DSERVER_NATIVE_STANDARD_COUNT; ++index) {
		if (!(mask & (UINT32_C(1) << index))) continue;
		int descriptor;
		do { descriptor = fcntl(owned[index], F_DUPFD_CLOEXEC, 3); }
		while (descriptor < 0 && errno == EINTR);
		if (descriptor < 0) {
			error = -errno;
			goto done;
		}
		prepared[index] = descriptor;
	}
	for (unsigned index = 0; index < DSERVER_NATIVE_STANDARD_COUNT; ++index) {
		if (!(mask & (UINT32_C(1) << index))) continue;
		error = validate(prepared[index], index, context);
		if (error) {
			if (error > 0) error = -EINVAL;
			goto done;
		}
	}
	// All received owners must retire before a destination slot is replaced.
	// In particular, no late close of an incoming low FD may erase a new alias.
	dserver_native_standard_discard_owned(owned);
	for (unsigned index = 0; index < DSERVER_NATIVE_STANDARD_COUNT; ++index) {
		if (!(mask & (UINT32_C(1) << index))) continue;
		int result;
		do { result = dup2(prepared[index], (int)index); } while (result < 0 && errno == EINTR);
		if (result < 0) {
			error = -errno;
			break;
		}
	}
done:
	dserver_native_standard_discard_owned(owned);
	dserver_native_standard_discard_owned(prepared);
	return error;
}

#endif
