// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef DARLINGSERVER_NATIVE_NULL_HPP
#define DARLINGSERVER_NATIVE_NULL_HPP

#include <darlingserver/native-standard-snapshot.hpp>
#include <darlingserver/native-standard-metadata.hpp>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <memory>
#include <new>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <utility>

namespace DarlingServer {
class StartupComposefsChild;
class NativeNullFixture;

// A fixed native startup resource, not a managed pathname or a guest device
// importer. Only the trusted startup producer can capture it. The retained
// descriptor pins the node for independent per-slot open descriptions.
class NativeNull final {
	friend class StartupComposefsChild;
	friend class ExternalSupervisor;
	friend class NativeNullFixture;
	FD _descriptor;
	const dev_t _device;
	const ino_t _inode;
	const dev_t _specialDevice;
	NativeNull(FD descriptor, const struct stat& metadata):
		_descriptor(std::move(descriptor)), _device(metadata.st_dev),
		_inode(metadata.st_ino), _specialDevice(metadata.st_rdev) {}

	// Validation alone never adopts an input or creates a capability. Keeping
	// this separate also lets native controls exercise wrong types and flags.
	static int inspect(int descriptor, struct stat& output) noexcept {
		struct stat metadata{};
		int result;
		do { result = fstat(descriptor, &metadata); } while (result < 0 && errno == EINTR);
		if (result < 0) return -errno;
		int flags;
		do { flags = fcntl(descriptor, F_GETFL); } while (flags < 0 && errno == EINTR);
		if (flags < 0) return -errno;
		do { result = fcntl(descriptor, F_GETFD); } while (result < 0 && errno == EINTR);
		if (result < 0) return -errno;
		if (!S_ISCHR(metadata.st_mode) || major(metadata.st_rdev) != 1 || minor(metadata.st_rdev) != 3 ||
			(flags & O_PATH) || (flags & O_ACCMODE) != O_RDWR || !(result & FD_CLOEXEC)) return -EINVAL;
		output = metadata;
		return 0;
	}

	static int openPrivate(const char* path, int extra, FD& output, struct stat& metadata) noexcept {
		int descriptor;
		do { descriptor = open(path, O_RDWR | O_CLOEXEC | O_NOCTTY | extra); } while (descriptor < 0 && errno == EINTR);
		if (descriptor < 0) return -errno;
		FD source(descriptor);
		if (int error = moveAboveStdio(source)) return error;
		if (int error = inspect(source.fd(), metadata)) return error;
		output = std::move(source);
		return 0;
	}

	static int capture(std::shared_ptr<const NativeNull>& output) {
		if (output) return -EBUSY;
		FD source;
		struct stat metadata{};
		if (int error = openPrivate("/dev/null", O_NOFOLLOW, source, metadata)) return error;
		try {
			auto captured = std::shared_ptr<const NativeNull>(new NativeNull(std::move(source), metadata));
			output = std::move(captured);
			return 0;
		} catch (const std::bad_alloc&) { return -ENOMEM; }
	}

public:
	NativeNull(const NativeNull&) = delete;
	NativeNull& operator=(const NativeNull&) = delete;

	// The caller owns the returned reference. It never occupies a standard
	// slot, and refusal preserves both the owner and an existing output.
	int duplicate(FD& output) const noexcept {
		if (output.fd() != -1) return -EBUSY;
		// dup would let one recipient change F_SETFL for every other
		// repair, including future attempts. Reopen the server's pinned
		// reference and verify the device before issuing the new description.
		char path[64];
		int length = std::snprintf(path, sizeof(path), "/proc/self/fd/%d", _descriptor.fd());
		if (length < 0 || static_cast<size_t>(length) >= sizeof(path)) return -EINVAL;
		FD source;
		struct stat metadata{};
		if (int error = openPrivate(path, 0, source, metadata)) return error;
		if (metadata.st_dev != _device || metadata.st_ino != _inode || metadata.st_rdev != _specialDevice)
			return -ESTALE;
		output = std::move(source);
		return 0;
	}

	// A closed standard slot gets the startup access and status flags.
	// The issuer and recipient may have distinct pins on the same node.
	int verifyIssuedFlags(int flags) const noexcept {
		int expected;
		do { expected = fcntl(_descriptor.fd(), F_GETFL); } while (expected < 0 && errno == EINTR);
		if (expected < 0) return -errno;
		// The startup pin opens /dev/null with O_NOFOLLOW. The issued
		// description follows the pinned procfs link and lacks only this bit.
		return flags == (expected & ~O_NOFOLLOW) ? 0 : -ESTALE;
	}

	// detachStdio opens the fixed device once and duplicates that description
	// into all three slots. Three independent opens are a different layout.
	int verifyDetached(const NativeStandardSnapshot& snapshot) const noexcept {
		for (size_t i = 0; i < snapshot.slots.size(); ++i) {
			const int fd = snapshot.slots[i].fd();
			if (fd < 3 || snapshot.descriptorFlags[i]) return -ESTALE;
			if (int error = verifyIssuedFlags(snapshot.flags[i])) return error;
			if (i) {
				if (int error = dserver_native_standard_verify_alias(snapshot.slots[0].fd(), fd)) return error;
			} else {
				NativeStandardMetadata first;
				if (int error = NativeStandardMetadata::read(fd, 0, first)) return error;
				if (!matches(first.device, first.inode, first.mode, first.specialDevice, first.statusFlags))
					return -ESTALE;
			}
		}
		return snapshot.verifyFlags();
	}

	// Preserve redirection within the replacement table while dropping
	// every alias to the inherited open description.
	int issueDetached(const NativeStandardSnapshot& original, NativeStandardSnapshot& output) const noexcept {
		for (const auto& slot : output.slots) if (slot.fd() >= 0) return -EBUSY;
		if (int error = verifyDetached(original)) return error;
		NativeStandardSnapshot fresh;
		FD first;
		if (int error = duplicate(first)) return error;
		if (int error = fresh.record(0, std::move(first))) return error;
		for (size_t i = 1; i < fresh.slots.size(); ++i) {
			int copy;
			do { copy = fcntl(fresh.slots[0].fd(), F_DUPFD_CLOEXEC, 3); } while (copy < 0 && errno == EINTR);
			if (copy < 0) return -errno;
			if (int error = fresh.record(i, FD(copy))) return error;
		}
		if (int error = verifyDetached(fresh)) return error;
		if (int error = original.verifyPrivateLayout(fresh.slots)) return error;
		output = std::move(fresh);
		return 0;
	}

	// This establishes the same pinned null-device node and issued access.
	// It does not prove which alias was supplied or any native slot position.
	bool matches(dev_t device, ino_t inode, mode_t mode, dev_t specialDevice, int flags) const noexcept {
		return device == _device && inode == _inode && S_ISCHR(mode) && specialDevice == _specialDevice &&
			!(flags & O_PATH) && (flags & O_ACCMODE) == O_RDWR;
	}
};
}

#endif
