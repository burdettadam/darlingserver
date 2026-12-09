#include <darlingserver/process.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/thread.hpp>
#include <cerrno>
#include <limits>
#include <new>
#include <system_error>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;

int Process::_readFilesystemToMemory(ProcessOperation operation,
	std::shared_ptr<const RetainedImageMemory> image, uintptr_t address,
	size_t requested, size_t& transferred, FD capturedWriter) {
	if (requested > readonlyDescriptorReadLimit) return -EINVAL;
	if (!operation.description || !operation.thread || !operation.session) return -EBADF;
	if (!image || !image->matches(eternalID(), operation.execSequence)) return -ESTALE;
	struct Work {
		ProcessOperation operation;
		std::shared_ptr<const RetainedImageMemory> image;
		FD capturedWriter;
		uintptr_t address;
		size_t requested;
		size_t transferred = 0;
		int error = 0;
	};
	try {
		auto owner = std::make_shared<Work>(Work{std::move(operation), std::move(image),
			std::move(capturedWriter), address, requested});
		auto* result = owner.get();
		// Move every owning input/result into the existing accepted-work owner.
		// Only the result pointer remains on the discardable caller stack.
		auto completed = Thread::runBlocking([process = shared_from_this(), work = std::move(owner)] {
			// std::mutex ownership belongs to this native worker throughout.
			RegularOpenDescription::PreparedOperation prepared(*work->operation.description);
			OpenDescriptionStatus before;
			if ((work->error = prepared.status(before))) return;
			constexpr uint64_t maximum = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
			if (before.offset > maximum || work->requested > maximum - before.offset) {
				work->error = -EOVERFLOW;
				return;
			}
			std::vector<uint8_t> bytes;
			if ((work->error = prepared.prepareRead(work->requested, bytes))) return;
			{
				std::shared_lock lock(process->_rwlock, std::defer_lock);
				std::shared_lock threadLock(work->operation.thread->_rwlock, std::defer_lock);
				std::lock(lock, threadLock);
				work->error = work->operation.session->startupIdentity ?
					process->_readonlyFilesystemPublicationStatusLocked(work->operation) :
					process->_filesystemPublicationStatusLocked(work->operation);
				if (!work->error && !work->image->matches(process->eternalID(), work->operation.execSequence))
					work->error = -ESTALE;
				if (work->error) return;
			}
			// No Process/Thread locks cross native delivery. Once progress exists,
			// neither caller retirement nor a later admission change can undo it.
			auto delivered = work->image->deliver(work->address, bytes);
			if ((work->error = delivered.error)) return;
			// This is the sole pending read and deliver bounds its actual count by
			// these exact prepared bytes. Acceptance cannot fail or allocate.
			(void)prepared.acceptRead(delivered.transferred);
			prepared.commit();
			work->transferred = delivered.transferred;
		});
		if (result->error) return result->error;
		transferred = result->transferred;
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	catch (const std::system_error& error) {
		const int code = error.code().value();
		return code > 0 ? -code : -EIO;
	}
}
