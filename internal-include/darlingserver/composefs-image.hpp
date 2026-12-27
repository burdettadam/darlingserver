// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <darlingserver/composefs-uapi.hpp>
#include <darlingserver/held-ownership.hpp>
#include <darlingserver/image-generation.hpp>
#include <algorithm>
#include <endian.h>
#include <sys/ioctl.h>

namespace DarlingServer::Filesystem::ComposefsImage {

inline int measure(int fd, const struct stat& observed, DeclarationGeneration& output) {
#if !DSERVER_HAVE_COMPOSEFS_VERITY
	(void)fd; (void)observed; (void)output;
	return -ENOTSUP;
#else
	// This is a kernel-defined flexible-array ABI, bounded to one SHA-256.
	alignas(struct fsverity_digest) uint8_t bytes[sizeof(struct fsverity_digest) + 32]{};
	auto* digest = reinterpret_cast<struct fsverity_digest*>(bytes);
	digest->digest_size = 32;
	if (ioctl(fd, FS_IOC_MEASURE_VERITY, digest) < 0) return -errno;
	if (digest->digest_algorithm != FS_VERITY_HASH_ALG_SHA256 || digest->digest_size != 32) return -ENOTSUP;
	struct fsverity_descriptor descriptor{};
	struct fsverity_read_metadata_arg request{};
	request.metadata_type = FS_VERITY_METADATA_TYPE_DESCRIPTOR;
	request.length = sizeof(descriptor);
	request.buf_ptr = reinterpret_cast<uintptr_t>(&descriptor);
	int length = ioctl(fd, FS_IOC_READ_VERITY_METADATA, &request);
	if (length < 0) return -errno;
	if (static_cast<size_t>(length) != sizeof(descriptor)) return -EIO;
	if (descriptor.version != 1 || descriptor.hash_algorithm != FS_VERITY_HASH_ALG_SHA256 ||
		descriptor.log_blocksize != 12 || descriptor.salt_size ||
		le64toh(descriptor.data_size) != static_cast<uint64_t>(observed.st_size)) return -ENOTSUP;
	struct stat after{};
	if (fstat(fd, &after) < 0) return -errno;
	if (!HeldOwnership::unchanged(observed, after)) return -ESTALE;
	std::copy(digest->digest, digest->digest + output.size(), output.begin());
	return 0;
#endif
}

}
