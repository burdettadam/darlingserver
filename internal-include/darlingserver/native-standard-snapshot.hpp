// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-standard-descriptors.h>
#include <darlingserver/utility.hpp>
#include <array>
#include <utility>

namespace DarlingServer {
// Private copies of observed open descriptions and their original status.
// F_GETFD on a local duplicate cannot describe a remote slot's CLOEXEC bit.
struct NativeStandardSnapshot {
	using Slots = std::array<FD, DSERVER_NATIVE_STANDARD_COUNT>;
	Slots slots;
	std::array<int, DSERVER_NATIVE_STANDARD_COUNT> flags{};

	int record(size_t i, FD descriptor) noexcept {
		if (i >= slots.size() || descriptor.fd() < 0) return -EINVAL;
		if (slots[i].fd() >= 0) return -EBUSY;
		int status;
		do { status = fcntl(descriptor.fd(), F_GETFL); } while (status < 0 && errno == EINTR);
		if (status < 0) return -errno;
		flags[i] = status;
		slots[i] = std::move(descriptor);
		return 0;
	}

	int compare(const NativeStandardSnapshot& current) const noexcept {
		// A later flag restoration cannot erase a mismatch observed at sampling.
		if (flags != current.flags) return -ESTALE;
		return compare(current.slots);
	}

	int compare(const Slots& current) const noexcept {
		for (size_t i = 0; i < current.size(); ++i) {
			const int original = slots[i].fd(), fd = current[i].fd();
			if (original < 0 || fd < 0) {
				if (original != fd) return -ESTALE;
				continue;
			}
			if (int error = dserver_native_standard_verify_alias(original, fd)) return error;
			int status;
			do { status = fcntl(fd, F_GETFL); } while (status < 0 && errno == EINTR);
			if (status < 0) return -errno;
			if (status != flags[i]) return -ESTALE;
		}
		return 0;
	}
};
}
