// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-startup.h>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <endian.h>
#include <fcntl.h>
#include <limits>
#include <sys/types.h>

namespace DarlingServer {
// The fixed Linux transport carries little-endian metadata. A valid packet
// alone carries no process, image, or descriptor authority.
struct SupervisorStandardProtocol {
	struct Binding {
		uint32_t format = 3;
		int32_t nativeProcess = -1;
		uint64_t processIdentity = UINT64_MAX;
		uint64_t imageSequence = 0;
		uint64_t attempt = 0;
		uint32_t phase = 2;
		uint32_t reserved = 0;
	};
	struct Slot {
		uint32_t present = 0;
		uint32_t descriptorFlags = 0;
		uint32_t statusFlags = 0;
		uint32_t mode = 0;
		uint64_t device = 0;
		uint64_t inode = 0;
		uint64_t specialDevice = 0;

		// Metadata equality alone cannot establish open-description identity.
		bool operator==(const Slot& other) const noexcept {
			return present == other.present && descriptorFlags == other.descriptorFlags &&
				statusFlags == other.statusFlags && mode == other.mode && device == other.device &&
				inode == other.inode && specialDevice == other.specialDevice;
		}
	};
	using Slots = std::array<Slot, 3>;
	static_assert(sizeof(Binding) == 40 && offsetof(Binding, reserved) == 36,
		"fixed native supervisor observation binding");
	static_assert(sizeof(Slot) == 40 && offsetof(Slot, device) == 16,
		"fixed native supervisor standard-slot row");
	static constexpr size_t requestSize = 40;
	static constexpr size_t responseSize = 160;

	static bool sameBinding(const Binding& left, const Binding& right) noexcept {
		return left.format == right.format && left.nativeProcess == right.nativeProcess &&
			left.processIdentity == right.processIdentity && left.imageSequence == right.imageSequence &&
			left.attempt == right.attempt && left.phase == right.phase && left.reserved == right.reserved;
	}
	static bool validBinding(const Binding& selected) noexcept {
		return selected.format == 3 && selected.nativeProcess > 0 && selected.processIdentity &&
			selected.processIdentity != UINT64_MAX && selected.imageSequence && selected.imageSequence == selected.attempt &&
			(selected.phase == dserver_exec_startup_admit || selected.phase == dserver_exec_startup_confirm) &&
			!selected.reserved;
	}

	static bool validSlot(const Slot& slot) noexcept {
		if (slot.present > 1) return false;
		if (!slot.present) return !slot.descriptorFlags && !slot.statusFlags && !slot.mode &&
			!slot.device && !slot.inode && !slot.specialDevice;
		// Preserve every bounded native object/status observation, including O_PATH
		// and unknown object kinds. Only the alias CLOEXEC bit is encoded separately.
		return !(slot.descriptorFlags & ~DSERVER_EXEC_STANDARD_CLOEXEC) &&
			slot.statusFlags <= static_cast<uint32_t>(std::numeric_limits<int>::max()) &&
			!(slot.statusFlags & O_CLOEXEC) &&
			slot.mode <= std::numeric_limits<mode_t>::max() &&
			slot.device <= std::numeric_limits<dev_t>::max() &&
			slot.inode <= std::numeric_limits<ino_t>::max() &&
			slot.specialDevice <= std::numeric_limits<dev_t>::max();
	}

	struct Request {
		uint32_t format, nativeProcess;
		uint64_t processIdentity, imageSequence, attempt;
		uint32_t phase, reserved;
	};
	// Installed private issue only. Both owners independently build the
	// complete packet. No field received from the peer selects an image.
	struct Command {
		uint64_t size;
		std::array<uint8_t, 32> digest;
		uint32_t uid, gid, mode, reserved = 0;
		template<class Executable>
		static Command fromExecutable(const Executable& executable) {
			const auto& payload = executable.payload();
			const auto& metadata = executable.metadata();
			return {payload.size, payload.digest, metadata.uid, metadata.gid, metadata.mode};
		}
		bool operator==(const Command& other) const noexcept {
			return size == other.size && digest == other.digest && uid == other.uid &&
				gid == other.gid && mode == other.mode && reserved == other.reserved;
		}
	};
	struct CommandRequest { Request header; Command image; };
	static_assert(sizeof(CommandRequest) == requestSize + 56);
	struct Response {
		Request echo;
		Slots slots;
	};
	static_assert(sizeof(Request) == requestSize && sizeof(Response) == responseSize);
	static_assert(offsetof(Response, slots) == requestSize);

	// The local binding remains format 3. Only an Admit expecting a
	// complete private issue uses the distinct request and echo on the wire.
	static int encode(const Binding& selected, Request& out, bool privateIssue = false) noexcept {
		if (!validBinding(selected) || (privateIssue && selected.phase != dserver_exec_startup_admit)) return -EINVAL;
		out = {htole32(privateIssue ? 16u : selected.format), htole32(static_cast<uint32_t>(selected.nativeProcess)),
			htole64(selected.processIdentity), htole64(selected.imageSequence), htole64(selected.attempt),
			htole32(selected.phase), htole32(selected.reserved)};
		return 0;
	}

	static int encodeCommand(const Binding& selected, const Command& command, CommandRequest& out) noexcept {
		if (!command.size || command.digest == std::array<uint8_t, 32>{} || command.reserved ||
			command.uid == UINT32_MAX || command.gid == UINT32_MAX || (command.mode & ~07777u) ||
			!(command.mode & 06000) || !(command.mode & 0111)) return -EINVAL;
		CommandRequest candidate{};
		if (int error = encode(selected, candidate.header, true)) return error;
		candidate.header.format = htole32(17);
		candidate.image = {htole64(command.size), command.digest, htole32(command.uid),
			htole32(command.gid), htole32(command.mode)};
		out = candidate;
		return 0;
	}

	static int encodeResponse(const Binding& expected, const Slots& slots, Response& out, bool privateIssue = false) noexcept {
		Response candidate{};
		if (int error = encode(expected, candidate.echo, privateIssue)) return error;
		for (size_t i = 0; i < slots.size(); ++i) {
			const auto& row = slots[i];
			if (!validSlot(row)) return -EPROTO;
			candidate.slots[i] = {htole32(row.present), htole32(row.descriptorFlags), htole32(row.statusFlags),
				htole32(row.mode), htole64(row.device), htole64(row.inode), htole64(row.specialDevice)};
		}
		out = candidate;
		return 0;
	}

	static int decode(const Request& request, const Response& response, Slots& out) noexcept {
		if (std::memcmp(&request, &response.echo, sizeof(request))) return -EPROTO;
		Slots candidate{};
		for (size_t i = 0; i < candidate.size(); ++i) {
			const auto& row = response.slots[i];
			candidate[i] = {le32toh(row.present), le32toh(row.descriptorFlags), le32toh(row.statusFlags),
				le32toh(row.mode), le64toh(row.device), le64toh(row.inode), le64toh(row.specialDevice)};
			if (!validSlot(candidate[i])) return -EPROTO;
		}
		out = candidate;
		return 0;
	}
};
}
