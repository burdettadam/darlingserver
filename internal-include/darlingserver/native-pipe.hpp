#ifndef _DARLINGSERVER_NATIVE_PIPE_HPP_
#define _DARLINGSERVER_NATIVE_PIPE_HPP_

#include <darlingserver/native-private-fd.hpp>
#include <cerrno>
#include <cstdio>
#include <cstdint>
#include <fcntl.h>
#include <memory>
#include <system_error>
#include <sys/stat.h>
#include <unistd.h>

namespace DarlingServer {

// Positive provenance for a pipe created here. The retained O_PATH reference
// pins its inode identity without retaining a reader or writer. Endpoint EOF,
// EPIPE and hangup therefore remain properties of the actual endpoint owners.
// There is deliberately no constructor accepting a client-supplied descriptor.
class NativePipe {
	FD _identity;
	dev_t _device;
	ino_t _inode;
	NativePipe(FD identity, dev_t device, ino_t inode):
		_identity(std::move(identity)), _device(device), _inode(inode) {}
public:
	static constexpr uint32_t readAccess = 1, writeAccess = 2;
	static std::shared_ptr<NativePipe> create(FD& reader, FD& writer) {
		if (&reader == &writer) throw std::system_error(EINVAL, std::generic_category());
		int descriptors[2];
		if (pipe2(descriptors, O_CLOEXEC) != 0)
			throw std::system_error(errno, std::generic_category());
		FD pendingReader(descriptors[0]), pendingWriter(descriptors[1]);
		struct stat original{};
		if (fstat(pendingReader.fd(), &original) != 0)
			throw std::system_error(errno, std::generic_category());
		char path[64];
		const int length = std::snprintf(path, sizeof(path), "/proc/self/fd/%d", pendingReader.fd());
		if (length < 0 || static_cast<size_t>(length) >= sizeof(path))
			throw std::system_error(EOVERFLOW, std::generic_category());
		FD identity(open(path, O_PATH | O_CLOEXEC));
		if (!identity) throw std::system_error(errno, std::generic_category());
		struct stat pinned{};
		if (fstat(identity.fd(), &pinned) != 0)
			throw std::system_error(errno, std::generic_category());
		if (!S_ISFIFO(pinned.st_mode) || pinned.st_dev != original.st_dev || pinned.st_ino != original.st_ino)
			throw std::system_error(EIO, std::generic_category());
		auto result = std::shared_ptr<NativePipe>(new NativePipe(std::move(identity), pinned.st_dev, pinned.st_ino));
		// No fallible operation follows publication of either endpoint.
		reader = std::move(pendingReader);
		writer = std::move(pendingWriter);
		return result;
	}
	// Reopen the pinned pipe inode, never a caller-supplied path. Opening
	// nonblocking avoids a wait for the opposite endpoint during startup.
	int privateEndpoint(int flags, FD& output) const noexcept {
		return reopen(_identity.fd(), _device, _inode, flags, output);
	}
private:
	friend class ExternalSupervisor;
	static int reopen(int pin, dev_t device, ino_t inode, int flags, FD& output) noexcept {
		if (output.fd() >= 0) return -EBUSY;
		const int access = flags & O_ACCMODE;
		if ((access != O_RDONLY && access != O_WRONLY) ||
			(flags & ~(O_ACCMODE | O_NONBLOCK | 0100000))) return -EOPNOTSUPP;
		char path[64];
		int length = std::snprintf(path, sizeof(path), "/proc/self/fd/%d", pin);
		if (length < 0 || static_cast<size_t>(length) >= sizeof(path)) return -EOVERFLOW;
		int fd;
		do { fd = open(path, access | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
		if (fd < 0) return -errno;
		FD endpoint(fd);
		if (int error = moveAboveStdio(endpoint)) return error;
		fd = endpoint.fd();
		struct stat info{};
		if (fstat(fd, &info)) return -errno;
		if (!S_ISFIFO(info.st_mode) || info.st_dev != device || info.st_ino != inode) return -ESTALE;
		if (fcntl(fd, F_SETFL, flags & O_NONBLOCK) < 0) return -errno;
		output = std::move(endpoint);
		return 0;
	}

public:
	// Reopening an anonymous pipe through procfs can add Linux O_LARGEFILE.
	static bool sameEndpointFlags(int original, int issued) noexcept {
		return issued == original || issued == (original | 0100000);
	}

	bool matches(dev_t device, ino_t inode) const noexcept {
		return device == _device && inode == _inode;
	}
};

}
#endif
