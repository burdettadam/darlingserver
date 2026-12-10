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
	using CaptureBinding = RetainedImageMemory::CaptureBinding;

	static int descriptor(const std::shared_ptr<const RetainedImageMemory>& image) {
		return image ? image->_memory.fd() : -1;
	}

	static int select(Process& process, CaptureBinding& output, uint64_t* admission = nullptr) {
		std::shared_lock lock(process._rwlock);
		if (process._dead || !process._dtapeTask || process.id() <= 0) return -ESRCH;
		if (!process._pendingExecAttempts.empty() || process._activeExecAttempt) return -EBUSY;
		output = {1, process.id(), process.eternalID(), process._execImageSequence};
		if (admission) *admission = process._lastExecAttempt;
		return 0;
	}

	// Only the source-bound fixture's validated supervisor exchange may call
	// this with an externally captured owner. A proc-looking FD alone supplies
	// no target provenance; the held-child/channel checks belong to that caller.
	// Consume the candidate on every path and preserve output on refusal.
	static int adoptSupervisorCapture(Process& process, const CaptureBinding& selected, uint64_t admission,
		FD memory, std::shared_ptr<const RetainedImageMemory>& output) {
		if (selected.format != 1 || selected.nativeProcess <= 0) return -EINVAL;
		if (selected.imageSequence) return -ESTALE;
		CaptureBinding current;
		if (int error = select(process, current)) return error;
		if (current.nativeProcess != selected.nativeProcess ||
			current.processIdentity != selected.processIdentity || current.imageSequence != selected.imageSequence)
			return -ESTALE;
		if (int error = RetainedImageMemory::validateMemory(memory.fd())) return error;
		std::shared_ptr<const RetainedImageMemory> candidate;
		try { candidate.reset(new RetainedImageMemory(std::move(memory), selected.processIdentity, selected.imageSequence)); }
		catch (const std::bad_alloc&) { return -ENOMEM; }
		{
			std::shared_lock lock(process._rwlock);
			if (process._dead || !process._dtapeTask) return -ESRCH;
			if (process.id() != selected.nativeProcess || process.eternalID() != selected.processIdentity ||
				process._execImageSequence != selected.imageSequence || process._lastExecAttempt != admission) return -ESTALE;
			if (!process._pendingExecAttempts.empty() || process._activeExecAttempt) return -EBUSY;
		}
		output = std::move(candidate);
		return 0;
	}

	static int capture(Process& process, int borrowedProcessDirectory,
		std::shared_ptr<const RetainedImageMemory>& output) {
		uint64_t identity, sequence, admission;
		{
			std::shared_lock lock(process._rwlock);
			if (process._dead || !process._dtapeTask) return -ESRCH;
			identity = process.eternalID();
			sequence = process._execImageSequence;
			admission = process._lastExecAttempt;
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
			if (process.eternalID() != identity || process._execImageSequence != sequence ||
				process._lastExecAttempt != admission) return -ESTALE;
		}
		output = std::move(candidate);
		return 0;
	}

	static int prepareSupervisorChannel(int channel, const struct ucred& supervisor) {
		return InitialImageMemoryCapture::prepareChannel(channel, supervisor);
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
		uint64_t admission = 0;
		if (int error = select(process, selected, &admission)) return error;
		if (selected.imageSequence) return -ESTALE;
		FD memory;
		if (int error = RetainedImageMemory::exchangeCapture(std::move(channel), supervisor, selected, -1, memory))
			return error;
		return adoptSupervisorCapture(process, selected, admission, std::move(memory), output);
	}

	struct InitialOwnerObservation {
		CaptureBinding binding;
		int memoryDescriptor = -1;
		uint64_t memoryDevice = 0, memoryInode = 0;
	};

	// Observe the real published native owner without supplying or retaining a
	// replacement. The weak reference can prove its eventual retirement after
	// Process/Thread registry disposal and accepted work have completed.
	static int observeInitialOwner(Process& process, InitialOwnerObservation& output,
		std::weak_ptr<const RetainedImageMemory>& lifetime) {
		std::shared_ptr<const RetainedImageMemory> image;
		InitialOwnerObservation candidate;
		{
			std::shared_lock lock(process._rwlock);
			if (process._dead || !process._dtapeTask) return -ESRCH;
			image = process._imageMemory;
			if (!image || !image->matches(process.eternalID(), process._execImageSequence)) return -ENOENT;
			if (!process._pendingExecAttempts.empty() || process._activeExecAttempt) return -EBUSY;
			candidate.binding = {1, process.id(), image->_processIdentity, image->_imageSequence};
		}
		struct stat metadata{};
		if (fstat(image->_memory.fd(), &metadata)) return -errno;
		candidate.memoryDescriptor = image->_memory.fd();
		candidate.memoryDevice = static_cast<uint64_t>(metadata.st_dev);
		candidate.memoryInode = static_cast<uint64_t>(metadata.st_ino);
		output = candidate;
		lifetime = image;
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
