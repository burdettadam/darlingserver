// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-standard-descriptors.h>
#include <darlingserver/native-private-fd.hpp>
#include <array>
#include <utility>

namespace DarlingServer {
// Private copies of observed open descriptions and their original status.
// F_GETFD on a local duplicate cannot describe a remote slot's CLOEXEC bit.
struct NativeStandardSnapshot {
	using Slots = std::array<FD, DSERVER_NATIVE_STANDARD_COUNT>;
	Slots slots;
	std::array<int, DSERVER_NATIVE_STANDARD_COUNT> flags{};
	std::array<uint32_t, DSERVER_NATIVE_STANDARD_COUNT> descriptorFlags{};

	static int readFlags(int descriptor) noexcept {
		int status;
		do { status = fcntl(descriptor, F_GETFL); } while (status < 0 && errno == EINTR);
		return status < 0 ? -errno : status;
	}

	static int verifyFlags(int descriptor, int expected) noexcept {
		const int status = readFlags(descriptor);
		if (status < 0) return status;
		return status == expected ? 0 : -ESTALE;
	}

	int record(size_t i, FD descriptor) noexcept {
		if (i >= slots.size() || descriptor.fd() < 0) return -EINVAL;
		if (slots[i].fd() >= 0) return -EBUSY;
		if (int error = moveAboveStdio(descriptor)) return error;
		const int status = readFlags(descriptor.fd());
		if (status < 0) return status;
		flags[i] = status;
		slots[i] = std::move(descriptor);
		return 0;
	}

	int compare(const NativeStandardSnapshot& current) const noexcept {
		// A later flag restoration cannot erase a mismatch observed at sampling.
		if (flags != current.flags || descriptorFlags != current.descriptorFlags) return -ESTALE;
		return compare(current.slots);
	}

	// Compare only identity when a private endpoint has replaced an
	// inherited one. Its former owner can still change the old flags.
	static int compareAliases(const Slots& expected, const Slots& current) noexcept {
		for (size_t i = 0; i < current.size(); ++i) {
			const int original = expected[i].fd(), fd = current[i].fd();
			if (original < 0 || fd < 0) {
				if (original != fd) return -ESTALE;
				continue;
			}
			if (int error = dserver_native_standard_verify_alias(original, fd)) return error;
		}
		return 0;
	}

	// Each replacement must be independent of every inherited description.
	// Redirected streams keep exactly their original alias relationships.
	int verifyPrivateLayout(const Slots& replacements) const noexcept {
		for (size_t i = 0; i < slots.size(); ++i) {
			if (replacements[i].fd() < 3) return -EPROTO;
			for (const auto& original : slots) {
				if (original.fd() < 0) continue;
				int alias = dserver_native_standard_verify_alias(original.fd(), replacements[i].fd());
				if (!alias) return -ESTALE;
				if (alias != -ESTALE) return alias;
			}
			for (size_t j = 0; j < i; ++j) {
				int before = -ESTALE;
				if (slots[i].fd() >= 0 && slots[j].fd() >= 0)
					before = dserver_native_standard_verify_alias(slots[i].fd(), slots[j].fd());
				if (before && before != -ESTALE) return before;
				int after = dserver_native_standard_verify_alias(replacements[i].fd(), replacements[j].fd());
				if (after && after != -ESTALE) return after;
				if (before != after) return -ESTALE;
			}
		}
		return 0;
	}

	int verifyFlags() const noexcept {
		for (size_t i = 0; i < slots.size(); ++i) {
			if (slots[i].fd() < 0) continue;
			if (int error = verifyFlags(slots[i].fd(), flags[i])) return error;
		}
		return 0;
	}

	int compare(const Slots& current) const noexcept {
		if (int error = compareAliases(slots, current)) return error;
		return verifyFlags();
	}
};
}
