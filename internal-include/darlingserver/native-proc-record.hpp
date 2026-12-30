// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/utility.hpp>
#include <cerrno>
#include <cstdio>
#include <sys/stat.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <string_view>
#include <sys/vfs.h>
#include <unistd.h>
#include <utility>

namespace DarlingServer::NativeProc {
// A supplied root belongs to the trusted observer. Never retry a failed
// lookup through another procfs mount. A task directory pins the view for
// related image and status reads, not the executable across a later exec.
inline int openTask(pid_t pid, int root, FD& output) noexcept {
	if (pid <= 0) return -EINVAL;
	if (output.fd() >= 0) return -EBUSY;
	char path[64];
	const int size = std::snprintf(path, sizeof(path), root == AT_FDCWD ? "/proc/%d" : "%d", pid);
	if (size <= 0 || static_cast<size_t>(size) >= sizeof(path)) return -EOVERFLOW;
	FD task(openat(root, path, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (task.fd() < 0) return -errno;
	struct statfs filesystem{};
	if (fstatfs(task.fd(), &filesystem)) return -errno;
	if (filesystem.f_type != PROC_SUPER_MAGIC) return -EPROTO;
	output = std::move(task);
	return 0;
}

inline int matchExecutable(int expected, int task) noexcept {
	struct stat selected{}, actual{};
	if (fstat(expected, &selected)) return -errno;
	if (!S_ISREG(selected.st_mode)) return -EINVAL;
	FD image(openat(task, "exe", O_PATH | O_CLOEXEC));
	if (image.fd() < 0) return -errno;
	if (fstat(image.fd(), &actual)) return -errno;
	return selected.st_dev == actual.st_dev && selected.st_ino == actual.st_ino ? 0 : -ESTALE;
}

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
