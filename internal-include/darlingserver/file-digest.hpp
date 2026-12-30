// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <memory>
#include <openssl/evp.h>
#include <unistd.h>

namespace DarlingServer::Filesystem {
// The caller pins the object and checks its size and stability. Positioned
// reads leave the shared loader offset untouched.
template<size_t BlockSize = 4096>
inline int fileDigest(int fd, uint64_t size, std::array<uint8_t, 32>& output) {
	std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
	if (!context) return -ENOMEM;
	if (EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) != 1) return -EIO;
	static_assert(BlockSize > 0);
	char buffer[BlockSize];
	for (uint64_t offset = 0; offset < size;) {
		auto count = pread(fd, buffer, std::min<uint64_t>(sizeof(buffer), size - offset), offset);
		if (count < 0) { if (errno == EINTR) continue; return -errno; }
		if (!count) return -ESTALE;
		if (EVP_DigestUpdate(context.get(), buffer, count) != 1) return -EIO;
		offset += count;
	}
	std::array<uint8_t, 32> digest{};
	unsigned length = 0;
	if (EVP_DigestFinal_ex(context.get(), digest.data(), &length) != 1 || length != digest.size()) return -EIO;
	output = digest;
	return 0;
}
}
