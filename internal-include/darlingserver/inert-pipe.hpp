#ifndef _DARLINGSERVER_INERT_PIPE_HPP_
#define _DARLINGSERVER_INERT_PIPE_HPP_

#include <darlingserver/utility.hpp>
#include <cerrno>
#include <fcntl.h>
#include <memory>
#include <poll.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

namespace DarlingServer {

// Kernel object identity and last-writer lifetime only. This object supplies
// neither credentials nor filesystem authority. Its reader pins the anonymous
// pipe; duplicated or queued SCM_RIGHTS writers keep that same pipe alive.
class InertPipe {
public:
	struct WriterIdentity {
		dev_t device = 0;
		ino_t inode = 0;
	};

	static std::shared_ptr<InertPipe> create(FD& writer) {
		int descriptors[2];
		if (pipe2(descriptors, O_CLOEXEC | O_NONBLOCK) != 0)
			throw std::system_error(errno, std::generic_category(), "Creating inert pipe");
		FD reader(descriptors[0]), pendingWriter(descriptors[1]);
		struct stat status{};
		if (fstat(reader.fd(), &status) != 0)
			throw std::system_error(errno, std::generic_category(), "Inspecting inert pipe");
		auto ownedReader = std::make_shared<FD>(std::move(reader));
		auto result = std::shared_ptr<InertPipe>(new InertPipe(std::move(ownedReader), status.st_dev, status.st_ino));
		writer = std::move(pendingWriter);
		return result;
	}

	// The caller owns and pins this received/duplicated descriptor throughout
	// inspection and use. No numeric descriptor, inode claim or cached name is
	// accepted as a substitute for inspection of the captured kernel object.
	static int inspectWriter(int descriptor, WriterIdentity& output) noexcept {
		int flags = fcntl(descriptor, F_GETFL);
		if (flags < 0) return -errno;
		if ((flags & O_ACCMODE) != O_WRONLY) return -EBADF;
		struct stat status{};
		if (fstat(descriptor, &status) != 0) return -errno;
		if (!S_ISFIFO(status.st_mode)) return -EBADF;
		output = {status.st_dev, status.st_ino};
		return 0;
	}

	bool matches(const WriterIdentity& writer) const noexcept {
		return writer.device == _device && writer.inode == _inode;
	}

	bool matches(int descriptor) const noexcept {
		WriterIdentity writer;
		return inspectWriter(descriptor, writer) == 0 && matches(writer);
	}

	int unreferenced(bool& output) const noexcept {
		struct pollfd event = {_reader->fd(), POLLHUP, 0};
		int result;
		do { result = poll(&event, 1, 0); } while (result < 0 && errno == EINTR);
		if (result < 0) return -errno;
		if (event.revents & (POLLERR | POLLNVAL)) return -EBADF;
		output = (event.revents & POLLHUP) != 0;
		return 0;
	}

	const std::shared_ptr<FD>& reader() const noexcept { return _reader; }

private:
	InertPipe(std::shared_ptr<FD> reader, dev_t device, ino_t inode):
		_reader(std::move(reader)), _device(device), _inode(inode) {}
	std::shared_ptr<FD> _reader;
	const dev_t _device;
	const ino_t _inode;
};
}

#endif
