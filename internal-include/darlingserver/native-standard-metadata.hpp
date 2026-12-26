// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-startup.h>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>

namespace DarlingServer {
// Both observers read object properties from their own retained descriptor.
// Descriptor flags are supplied separately by the source table.
struct NativeStandardMetadata {
	bool open = false;
	uint32_t descriptorFlags = 0;
	int statusFlags = 0;
	dev_t device = 0;
	ino_t inode = 0;
	mode_t mode = 0;
	dev_t specialDevice = 0;

	static int read(int descriptor, uint32_t flags, NativeStandardMetadata& slot) noexcept {
		if (!dserver_exec_standard_descriptor_valid(descriptor, flags)) return -EINVAL;
		if (descriptor == -1) {
			slot = {};
			return 0;
		}
		struct stat metadata{};
		int result;
		do { result = fstat(descriptor, &metadata); } while (result < 0 && errno == EINTR);
		if (result < 0) return -errno;
		do { result = fcntl(descriptor, F_GETFL); } while (result < 0 && errno == EINTR);
		if (result < 0) return -errno;
		slot.open = true;
		slot.statusFlags = result;
		slot.device = metadata.st_dev;
		slot.inode = metadata.st_ino;
		slot.mode = metadata.st_mode;
		slot.specialDevice = metadata.st_rdev;
		slot.descriptorFlags = flags;
		return 0;
	}
};
}
