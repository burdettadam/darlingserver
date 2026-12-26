// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/utility.hpp>
#include <cerrno>
#include <fcntl.h>
#include <linux/magic.h>
#include <string_view>
#include <sys/vfs.h>
#include <unistd.h>

namespace DarlingServer::NativeProc {
// Read and verify the same pinned procfs object. Reserve one byte beyond
// the largest accepted record so EOF can be observed before publication.
inline int readRecord(const char* path, char* buffer, size_t capacity, std::string_view& record,
	int directory = AT_FDCWD) noexcept {
	FD input(openat(directory, path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
	if (input.fd() < 0) return -errno;
	struct statfs info{};
	if (fstatfs(input.fd(), &info)) return -errno;
	if (info.f_type != PROC_SUPER_MAGIC) return -EPROTO;
	size_t used = 0;
	while (used < capacity) {
		ssize_t n = read(input.fd(), buffer + used, capacity - used);
		if (n < 0 && errno == EINTR) continue;
		if (n < 0) return -errno;
		if (!n) {
			record = {buffer, used};
			return 0;
		}
		used += n;
	}
	return -EOVERFLOW;
}
}
