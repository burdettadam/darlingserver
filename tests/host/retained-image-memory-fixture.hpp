#ifndef _DARLINGSERVER_RETAINED_IMAGE_MEMORY_FIXTURE_HPP_
#define _DARLINGSERVER_RETAINED_IMAGE_MEMORY_FIXTURE_HPP_

#include <darlingserver/process.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/magic.h>
#include <new>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

namespace DarlingServer {

// This definition is linked only into owned-memory fixtures. The caller holds
// its own native child (or its own process) at a known image with controlled
// anonymous destinations. It retains the matching proc directory and native
// lifetime through local capture. The selected Server fixture may instead use
// its exact supervisor's one-shot capture for that same held initial child.
// Neither path is a production descriptor import or guest-facing provider.
class RetainedImageMemoryFixture {
public:
	// Fixed native-fixture wire shape, echoed by the one-shot supervisor. The
	// process/image fields are selected before IPC and rechecked at publication;
	// a reply cannot choose a different Process or relabel a replaced image.
	struct CaptureBinding {
		uint32_t format = 1;
		int32_t nativeProcess = -1;
		uint64_t processIdentity = EternalIDInvalid;
		uint64_t imageSequence = 0;
	};
	static_assert(sizeof(CaptureBinding) == 24, "fixed supervisor capture binding");

	static int descriptor(const std::shared_ptr<const RetainedImageMemory>& image) {
		return image ? image->_memory.fd() : -1;
	}

	static int select(Process& process, CaptureBinding& output) {
		std::shared_lock lock(process._rwlock);
		if (process._dead || !process._dtapeTask || process.id() <= 0) return -ESRCH;
		if (!process._pendingExecAttempts.empty() || process._activeExecAttempt) return -EBUSY;
		output = {1, process.id(), process.eternalID(), process._lastExecAttempt};
		return 0;
	}

	// Only the source-bound fixture's validated supervisor exchange may call
	// this with an externally captured owner. A proc-looking FD alone supplies
	// no target provenance; the held-child/channel checks belong to that caller.
	// Consume the candidate on every path and preserve output on refusal.
	static int adoptSupervisorCapture(Process& process, const CaptureBinding& selected,
		FD memory, std::shared_ptr<const RetainedImageMemory>& output) {
		if (selected.format != 1 || selected.nativeProcess <= 0) return -EINVAL;
		if (selected.imageSequence) return -ESTALE;
		CaptureBinding current;
		if (int error = select(process, current)) return error;
		if (current.nativeProcess != selected.nativeProcess ||
			current.processIdentity != selected.processIdentity || current.imageSequence != selected.imageSequence)
			return -ESTALE;
		if (memory.fd() < 0) return -EBADF;
		struct stat metadata{};
		struct statfs filesystem{};
		if (fstat(memory.fd(), &metadata) || fstatfs(memory.fd(), &filesystem)) return -errno;
		const int flags = fcntl(memory.fd(), F_GETFL), descriptorFlags = fcntl(memory.fd(), F_GETFD);
		if (flags < 0 || descriptorFlags < 0) return -errno;
		if (!S_ISREG(metadata.st_mode) || filesystem.f_type != PROC_SUPER_MAGIC ||
			(flags & O_ACCMODE) != O_WRONLY || (flags & (O_PATH | O_APPEND | O_NONBLOCK)) ||
			!(descriptorFlags & FD_CLOEXEC)) return -EINVAL;
		std::shared_ptr<const RetainedImageMemory> candidate;
		try { candidate.reset(new RetainedImageMemory(std::move(memory), selected.processIdentity, selected.imageSequence)); }
		catch (const std::bad_alloc&) { return -ENOMEM; }
		{
			std::shared_lock lock(process._rwlock);
			if (process._dead || !process._dtapeTask) return -ESRCH;
			if (process.id() != selected.nativeProcess || process.eternalID() != selected.processIdentity ||
				process._lastExecAttempt != selected.imageSequence) return -ESTALE;
			if (!process._pendingExecAttempts.empty() || process._activeExecAttempt) return -EBUSY;
		}
		output = std::move(candidate);
		return 0;
	}

	static int capture(Process& process, int borrowedProcessDirectory,
		std::shared_ptr<const RetainedImageMemory>& output) {
		uint64_t identity, sequence;
		{
			std::shared_lock lock(process._rwlock);
			if (process._dead || !process._dtapeTask) return -ESRCH;
			identity = process.eternalID();
			sequence = process._lastExecAttempt;
		}
		FD directory(fcntl(borrowedProcessDirectory, F_DUPFD_CLOEXEC, 0));
		if (directory.fd() < 0) return -errno;
		struct stat metadata{};
		struct statfs filesystem{};
		if (fstat(directory.fd(), &metadata) || fstatfs(directory.fd(), &filesystem)) return -errno;
		if (!S_ISDIR(metadata.st_mode) || filesystem.f_type != PROC_SUPER_MAGIC) return -EINVAL;
		FD memory(openat(directory.fd(), "mem", O_WRONLY | O_CLOEXEC | O_NOFOLLOW));
		if (memory.fd() < 0) return -errno;
		std::shared_ptr<const RetainedImageMemory> candidate;
		try { candidate.reset(new RetainedImageMemory(std::move(memory), identity, sequence)); }
		catch (const std::bad_alloc&) { return -ENOMEM; }
		{
			std::shared_lock lock(process._rwlock);
			if (process._dead || !process._dtapeTask) return -ESRCH;
			if (process.eternalID() != identity || process._lastExecAttempt != sequence) return -ESTALE;
		}
		output = std::move(candidate);
		return 0;
	}

	static int prepareSupervisorChannel(int channel, const struct ucred& supervisor) {
		int type = 0, domain = 0;
		socklen_t size = sizeof(type);
		if (getsockopt(channel, SOL_SOCKET, SO_TYPE, &type, &size) < 0) return -errno;
		if (size != sizeof(type) || type != SOCK_SEQPACKET) return -EINVAL;
		size = sizeof(domain);
		if (getsockopt(channel, SOL_SOCKET, SO_DOMAIN, &domain, &size) < 0) return -errno;
		if (size != sizeof(domain) || domain != AF_UNIX) return -EINVAL;
		struct ucred peer{};
		size = sizeof(peer);
		if (getsockopt(channel, SOL_SOCKET, SO_PEERCRED, &peer, &size) < 0) return -errno;
		if (size != sizeof(peer) || peer.pid != supervisor.pid ||
			peer.uid != supervisor.uid || peer.gid != supervisor.gid) return -EPERM;
		const int enabled = 1, flags = fcntl(channel, F_GETFD);
		if (flags < 0) return -errno;
		if (setsockopt(channel, SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)) < 0 ||
			fcntl(channel, F_SETFD, flags | FD_CLOEXEC) < 0) return -errno;
		return 0;
	}

	// One source-bound supervisor, one initial-image request and one response.
	// The caller separately owns the still-held original native child and its
	// registered Thread. The supervisor independently binds that child before
	// opening its memory; ordinary-caller permission qualification is not implied.
	// This consumes the channel, including on refusal, and retires it before
	// publishing the retained image or performing any data delivery.
	static int captureFromSupervisor(Process& process, FD channel, const struct ucred& supervisor,
		std::shared_ptr<const RetainedImageMemory>& output) {
		CaptureBinding selected;
		if (int error = select(process, selected)) return error;
		if (selected.imageSequence) return -ESTALE;
		if (int error = prepareSupervisorChannel(channel.fd(), supervisor)) return error;
		const ssize_t sent = send(channel.fd(), &selected, sizeof(selected), MSG_NOSIGNAL);
		if (sent < 0) return -errno;
		if (sent != static_cast<ssize_t>(sizeof(selected))) return -EPROTO;
		struct pollfd pending{channel.fd(), POLLIN, 0};
		const int ready = poll(&pending, 1, 15000);
		if (ready < 0) return -errno;
		if (ready != 1 || !(pending.revents & POLLIN)) return -ETIMEDOUT;
		CaptureBinding received{};
		struct iovec payload{&received, sizeof(received)};
		alignas(cmsghdr) char ancillary[CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(struct ucred))]{};
		struct msghdr message{};
		message.msg_iov = &payload;
		message.msg_iovlen = 1;
		message.msg_control = ancillary;
		message.msg_controllen = sizeof(ancillary);
		const ssize_t count = recvmsg(channel.fd(), &message, MSG_CMSG_CLOEXEC);
		if (count < 0) return -errno;
		FD memory;
		unsigned descriptors = 0, credentials = 0;
		bool shape = true;
		struct ucred sender{};
		for (auto* header = CMSG_FIRSTHDR(&message); header; header = CMSG_NXTHDR(&message, header)) {
			if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS &&
				header->cmsg_len >= CMSG_LEN(0)) {
				const size_t bytes = header->cmsg_len - CMSG_LEN(0);
				if (bytes % sizeof(int)) shape = false;
				for (size_t index = 0; index < bytes / sizeof(int); ++index) {
					int descriptor = -1;
					std::memcpy(&descriptor, CMSG_DATA(header) + index * sizeof(int), sizeof(descriptor));
					FD owner(descriptor);
					if (++descriptors == 1) memory = std::move(owner);
				}
			} else if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_CREDENTIALS &&
				header->cmsg_len == CMSG_LEN(sizeof(sender))) {
				++credentials;
				std::memcpy(&sender, CMSG_DATA(header), sizeof(sender));
			} else shape = false;
		}
		channel = FD();
		if (count != static_cast<ssize_t>(sizeof(received)) || (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
			!shape || descriptors != 1 || credentials != 1 ||
			sender.pid != supervisor.pid || sender.uid != supervisor.uid || sender.gid != supervisor.gid ||
			std::memcmp(&received, &selected, sizeof(selected))) return -EPROTO;
		return adoptSupervisorCapture(process, selected, std::move(memory), output);
	}

	static int read(Process& process, const std::shared_ptr<Thread>& thread, int receivedWriter,
		std::shared_ptr<const RetainedImageMemory> image, uintptr_t address,
		size_t requested, size_t& transferred) {
		FD captured;
		Filesystem::ProcessOperation operation;
		if (int error = process._selectReadonlyFilesystemDescriptor(thread, receivedWriter, captured, operation))
			return error;
		return process._readFilesystemToMemory(std::move(operation), std::move(image), address,
			requested, transferred, std::move(captured));
	}
};
}
#endif
