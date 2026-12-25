// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <array>
#include <cstdint>

namespace DarlingServer {
// An immutable expectation supplied by the installed generation. The
// overlay handle identifies a candidate only. This record grants no IDs.
struct ExecPublication {
	std::array<uint8_t, 32> generation, digest;
	uint64_t size;
	uint32_t uid, gid, mode;

	bool sameDeclaration(const ExecPublication& other) const noexcept {
		return generation == other.generation && digest == other.digest && size == other.size &&
			uid == other.uid && gid == other.gid && mode == other.mode;
	}
};
}
