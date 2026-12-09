#ifndef _DARLINGSERVER_RETAINED_IMAGE_MEMORY_FIXTURE_HPP_
#define _DARLINGSERVER_RETAINED_IMAGE_MEMORY_FIXTURE_HPP_

#include <darlingserver/process.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <cerrno>
#include <fcntl.h>
#include <linux/magic.h>
#include <new>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

namespace DarlingServer {

// This definition is linked only into owned-memory fixtures. The caller holds
// its own native child (or its own process) at a known image with controlled
// anonymous destinations. It retains the matching proc directory and native
// lifetime through capture. None of these preconditions is a runtime API.
class RetainedImageMemoryFixture {
public:
	static int descriptor(const std::shared_ptr<const RetainedImageMemory>& image) {
		return image ? image->_memory.fd() : -1;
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
