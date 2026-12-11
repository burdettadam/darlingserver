#ifndef _DARLINGSERVER_SEALED_PAYLOAD_HPP_
#define _DARLINGSERVER_SEALED_PAYLOAD_HPP_

#include <darlingserver/readable-object.hpp>
#include <darlingserver/native-work.hpp>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <limits>
#include <memory>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#if defined(__has_include)
#if __has_include(<linux/memfd.h>)
#include <linux/memfd.h>
#endif
#endif

namespace DarlingServer::Filesystem {
namespace SealedPayload {
inline bool sameSealedSourceObservation(const struct stat& a, const struct stat& b) {
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_size == b.st_size &&
        a.st_mode == b.st_mode && a.st_uid == b.st_uid && a.st_gid == b.st_gid &&
        a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec &&
        a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}

// Shared installation/executable snapshot mechanism. The caller obtains size
// and digest from its admitted source record; hashing arbitrary current bytes
// does not create source authority. The output is read-only, fully sealed and
// compared to that expected digest after sealing. Failure preserves output.
inline NativeWorkOutcome capture(const NativeWorkContext& work, const ReadableObject& source, uint64_t expectedSize,
    const std::array<uint8_t, 32>& expectedDigest, uint64_t maximumSize,
    ReadableObject& output) {
	auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
#if !defined(SYS_memfd_create) || !defined(MFD_CLOEXEC) || !defined(MFD_ALLOW_SEALING) || \
	!defined(F_ADD_SEALS) || !defined(F_GET_SEALS) || !defined(F_SEAL_WRITE) || \
	!defined(F_SEAL_GROW) || !defined(F_SEAL_SHRINK) || !defined(F_SEAL_SEAL)
	(void)source; (void)expectedSize; (void)expectedDigest; (void)maximumSize; (void)output;
	return {-ENOTSUP};
#else
	if (expectedSize > maximumSize) return {-EFBIG};
	if (expectedSize > static_cast<uint64_t>(std::numeric_limits<off_t>::max())) return {-EOVERFLOW};
	struct stat before{}, after{};
	if (fstat(source.descriptor(), &before) < 0) return {-errno};
	if (before.st_size < 0 || static_cast<uint64_t>(before.st_size) != expectedSize) return {-ESTALE};
	outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	int created = syscall(SYS_memfd_create, "darling-sealed-payload", MFD_CLOEXEC | MFD_ALLOW_SEALING);
	if (created < 0) return {-errno};
	FD copy(created);
	char buffer[16384];
	uint64_t offset = 0;
	while (offset < expectedSize) {
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		size_t count = 0;
		int error = source.readAt(buffer, std::min<uint64_t>(sizeof(buffer), expectedSize - offset), offset, count);
		if (error == -EINTR) continue;
		if (error < 0) return {error};
		if (!count) return {-ESTALE};
		for (size_t written = 0; written < count;) {
			outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
			ssize_t result = pwrite(copy.fd(), buffer + written, count - written, static_cast<off_t>(offset + written));
			if (result < 0) { if (errno == EINTR) continue; return {-errno}; }
			if (!result) return {-EIO};
			written += result;
		}
		offset += count;
	}
	size_t extra = 0;
	int error;
	do {
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		error = source.readAt(buffer, 1, expectedSize, extra);
	} while (error == -EINTR);
	if (error < 0) return {error};
	if (extra) return {-ESTALE};
	outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	if (fstat(source.descriptor(), &after) < 0) return {-errno};
	if (!sameSealedSourceObservation(before, after)) return {-ESTALE};
	outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	constexpr int seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
	if (fcntl(copy.fd(), F_ADD_SEALS, seals) < 0) return {-errno};
	outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	int actualSeals = fcntl(copy.fd(), F_GET_SEALS);
	if (actualSeals < 0) return {-errno};
	if ((actualSeals & seals) != seals) return {-ENOTSUP};

	// Reopen only this newly created sealed memfd as O_RDONLY. The original
	// installation member is never reopened or given stronger native access.
	// Verify the reopened object before publishing or consuming its bytes.
	outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	char name[64];
	std::snprintf(name, sizeof(name), "/proc/self/fd/%d", copy.fd());
	FD readOnly(open(name, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY));
	if (readOnly.fd() < 0) return {-errno};
	outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	ReadableObject candidate;
	error = ReadableObject::pin(readOnly.fd(), candidate);
	if (error < 0) return {error};
	outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	bool same = false;
	error = candidate.matches(copy.fd(), same);
	if (error < 0) return {error};
	if (!same) return {-ESTALE};
	outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	if (fstat(candidate.descriptor(), &after) < 0) return {-errno};
	if (after.st_size < 0 || static_cast<uint64_t>(after.st_size) != expectedSize) return {-ESTALE};

	// Hash after sealing the copy itself. Another same-native-UID process may
	// have found the temporary fd through procfs before seals were installed;
	// hashing only the source during copying would leave a mutation window.
	outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> hash(EVP_MD_CTX_new(), EVP_MD_CTX_free);
	if (!hash) return {-ENOMEM};
	if (EVP_DigestInit_ex(hash.get(), EVP_sha256(), nullptr) != 1) return {-EIO};
	for (offset = 0; offset < expectedSize;) {
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		size_t count = 0;
		error = candidate.readAt(buffer, std::min<uint64_t>(sizeof(buffer), expectedSize - offset), offset, count);
		if (error == -EINTR) continue;
		if (error < 0) return {error};
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		if (!count || EVP_DigestUpdate(hash.get(), buffer, count) != 1) return {-EIO};
		offset += count;
	}
	outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	std::array<uint8_t, 32> actual{};
	unsigned length = 0;
	if (EVP_DigestFinal_ex(hash.get(), actual.data(), &length) != 1 || length != actual.size()) return {-EIO};
	if (actual != expectedDigest) return {-ESTALE};
	outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	output = std::move(candidate);
	return {};
#endif
}

inline int capture(const ReadableObject& source, uint64_t expectedSize,
    const std::array<uint8_t, 32>& expectedDigest, uint64_t maximumSize,
    ReadableObject& output) {
	return capture(NativeWorkContext(), source, expectedSize, expectedDigest, maximumSize, output).error;
}
}
}
#endif
