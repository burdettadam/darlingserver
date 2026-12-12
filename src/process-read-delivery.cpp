#include <darlingserver/process.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/readonly-filesystem-protocol.h>
#include <darlingserver/thread.hpp>
#include <algorithm>
#include <cerrno>
#include <limits>
#include <new>
#include <system_error>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;

namespace {
constexpr uint32_t retiredCallerReasons =
	static_cast<uint32_t>(BlockingCancellationReason::StackRetired) |
	static_cast<uint32_t>(BlockingCancellationReason::ThreadDied);
}

int Process::_readFilesystemToMemory(ProcessOperation operation,
	std::shared_ptr<const RetainedImageMemory> image, uintptr_t address,
	size_t requested, size_t& transferred, FD capturedWriter) {
	if (requested > readonlyDescriptorReadLimit) return -EINVAL;
	if (!operation.description || !operation.thread || !operation.session) return -EBADF;
	if (!image || !image->matches(eternalID(), operation.imageSequence)) return -ESTALE;
	struct Work {
		ProcessOperation operation;
		std::shared_ptr<const RetainedImageMemory> image;
		FD capturedWriter;
		uintptr_t address;
		size_t requested;
		size_t transferred = 0;
		int error = 0;
	};
	// This check owns no captures on the caller stack. The submitted callable
	// keeps Work and Process alive during accepted execution or refused recheck.
	auto publicationStatus = [](Process& process, const Work& work,
		const BlockingCancellation* cancellation) {
		std::shared_lock lock(process._rwlock, std::defer_lock);
		std::shared_lock threadLock(work.operation.thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		int error = work.operation.session->startupIdentity ?
			process._readonlyFilesystemPublicationStatusLocked(work.operation) :
			process._filesystemPublicationStatusLocked(work.operation);
		if (!error && !work.image->matches(process.eternalID(), work.operation.imageSequence)) error = -ESTALE;
		// Domain retirement invalidates publication first. Only an accepted,
		// discarded caller adds a refusal while its Process selection is current.
		const bool requested = cancellation && cancellation->cancellationRequested();
		if (!error && requested &&
			(cancellation->cancellationReasons() & retiredCallerReasons)) error = -ESRCH;
		return error;
	};
	try {
		auto owner = std::make_shared<Work>(Work{std::move(operation), std::move(image),
			std::move(capturedWriter), address, requested});
		auto* result = owner.get();
		BlockingWorkOptions options;
		options.provenance.processIdentity = eternalID();
		options.provenance.threadIdentity = result->operation.threadIdentity;
		options.provenance.imageSequence = result->operation.imageSequence;
		options.provenance.execSequence = result->operation.execSequence;
		options.provenance.phase = BlockingWorkPhase::ImageOperation;
		options.provenance.kind = BlockingWorkKind::Read;
		options.cancellationDomain = result->operation.blockingDomain;
		// Move every owning input/result into the submission owner.
		// Only the result pointer remains on the discardable caller stack.
		auto submission = Thread::submitBlocking(std::move(options),
			[process = shared_from_this(), work = std::move(owner), publicationStatus](const BlockingCancellation& cancellation) {
			auto status = [&] { return publicationStatus(*process, *work, &cancellation); };
			if ((work->error = status())) return;
			// The native worker owns the shared-description mutex throughout.
			NativeWorkContext context([cancellation]() noexcept { return cancellation.retirementRequested(); });
			RegularOpenDescription::PreparedOperation prepared(context, *work->operation.description);
			if ((work->error = Process::_nativeWorkStatus(prepared.admission(), status()))) return;
			OpenDescriptionStatus before;
			if ((work->error = prepared.status(before))) return;
			constexpr uint64_t maximum = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
			if (before.offset > maximum || work->requested > maximum - before.offset) {
				work->error = -EOVERFLOW;
				return;
			}
			std::vector<uint8_t> bytes;
			const auto source = prepared.prepareRead(context, work->requested, bytes);
			if ((work->error = Process::_nativeWorkStatus(source, status()))) return;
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
		if (!submission.completed()) {
			if (int error = publicationStatus(*this, *result, nullptr)) return error;
		}
		// A current selection has no guest errno for a sealed/exhausted domain.
		// Preserve the throwing compatibility path, never consume an empty result.
		auto completed = std::move(submission).completion();
		if (result->error) return result->error;
		transferred = result->transferred;
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	catch (const std::system_error& error) {
		const int code = error.code().value();
		return code > 0 ? -code : -EIO;
	}
}

int Process::_readFilesystemToMemory(ProcessOperation operation,
	std::shared_ptr<const RetainedImageMemory> image, std::vector<ReadDestination> destinations,
	bool positional, uint64_t offset, size_t& transferred, FD capturedWriter, bool publishedOwner) {
	if (!operation.description || !operation.thread || !operation.session) return -EBADF;
	if (!image || !image->matches(eternalID(), operation.imageSequence)) return -ESTALE;
	if (destinations.size() > DSERVER_READONLY_FILESYSTEM_IOV_MAX) return -EINVAL;
	uint64_t requested = 0;
	for (const auto& destination : destinations) {
		if (destination.length > static_cast<uint64_t>(std::numeric_limits<ssize_t>::max()) - requested)
			return -EINVAL;
		requested += destination.length;
	}
	struct Work {
		ProcessOperation operation;
		std::shared_ptr<const RetainedImageMemory> image;
		FD capturedWriter;
		std::vector<ReadDestination> destinations;
		const bool positional, publishedOwner;
		const uint64_t offset;
		const size_t requested;
		size_t transferred = 0;
		int error = 0;
	};
	auto publicationStatus = [](Process& process, const Work& work,
		const BlockingCancellation* cancellation) {
		std::shared_lock lock(process._rwlock, std::defer_lock);
		std::shared_lock threadLock(work.operation.thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		int error = work.operation.session->startupIdentity ?
			process._readonlyFilesystemPublicationStatusLocked(work.operation) :
			process._filesystemPublicationStatusLocked(work.operation);
		if (!error && (!work.image->matches(process.eternalID(), work.operation.imageSequence) ||
			(work.publishedOwner && process._imageMemory != work.image))) error = -ESTALE;
		const bool requested = cancellation && cancellation->cancellationRequested();
		if (!error && requested &&
			(cancellation->cancellationReasons() & retiredCallerReasons)) error = -ESRCH;
		return error;
	};
	try {
		auto owner = std::make_shared<Work>(Work{std::move(operation), std::move(image),
			std::move(capturedWriter), std::move(destinations), positional, publishedOwner,
			offset, static_cast<size_t>(requested)});
		auto* result = owner.get();
		BlockingWorkOptions options;
		options.provenance.processIdentity = eternalID();
		options.provenance.threadIdentity = result->operation.threadIdentity;
		options.provenance.imageSequence = result->operation.imageSequence;
		options.provenance.execSequence = result->operation.execSequence;
		options.provenance.phase = BlockingWorkPhase::ImageOperation;
		options.provenance.kind = positional ? BlockingWorkKind::PositionedRead : BlockingWorkKind::Read;
		options.cancellationDomain = result->operation.blockingDomain;
		auto submission = Thread::submitBlocking(std::move(options),
			[process = shared_from_this(), work = std::move(owner), publicationStatus](const BlockingCancellation& cancellation) {
			auto status = [&] { return publicationStatus(*process, *work, &cancellation); };
			if ((work->error = status())) return;
			// The native worker owns this one shared-description lock throughout
			// all bounded source chunks and all captured destination vectors.
			NativeWorkContext context([cancellation]() noexcept { return cancellation.retirementRequested(); });
			RegularOpenDescription::CountedReadOperation prepared(
				context, *work->operation.description, work->positional, work->offset);
			if ((work->error = Process::_nativeWorkStatus(prepared.admission(), status()))) return;
			try {
				size_t vectorIndex = 0;
				uint64_t vectorOffset = 0;
				for (;;) {
					if ((work->error = status())) break;
					const size_t wanted = std::min(work->requested - work->transferred,
						static_cast<size_t>(readonlyDescriptorReadLimit));
					std::vector<uint8_t> bytes;
					const auto source = prepared.prepareChunk(context, wanted, bytes);
					if ((work->error = Process::_nativeWorkStatus(source, status()))) break;
					if (bytes.empty()) break; // Zero/EOF never inspect the destination.
					size_t used = 0;
					while (used < bytes.size()) {
						while (vectorIndex < work->destinations.size() &&
							vectorOffset == work->destinations[vectorIndex].length) {
							++vectorIndex; vectorOffset = 0;
						}
						if (vectorIndex == work->destinations.size()) { work->error = -EIO; break; }
						const auto& destination = work->destinations[vectorIndex];
						const size_t count = static_cast<size_t>(std::min<uint64_t>(
							destination.length - vectorOffset, bytes.size() - used));
						constexpr uint64_t maximum = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
						if (destination.address > maximum || vectorOffset > maximum - destination.address ||
							count > maximum - destination.address - vectorOffset ||
							destination.address + vectorOffset > std::numeric_limits<uintptr_t>::max()) {
							work->error = -EFAULT; break;
						}
						if ((work->error = status())) break;
						auto delivery = work->image->deliver(
							static_cast<uintptr_t>(destination.address + vectorOffset), bytes.data() + used, count);
						// Accept each native prefix immediately. No allocation, lock
						// acquisition or later admission check can lose these bytes.
						(void)prepared.acceptDelivery(delivery.transferred);
						work->transferred += delivery.transferred;
						used += delivery.transferred;
						vectorOffset += delivery.transferred;
						if ((work->error = delivery.error) || delivery.transferred != count) break;
					}
					if (work->error || used != bytes.size() || bytes.size() != wanted ||
						work->transferred == work->requested) break;
				}
			} catch (const std::bad_alloc&) { work->error = -ENOMEM; }
			catch (const std::system_error& error) {
				work->error = error.code().value() > 0 ? -error.code().value() : -EIO;
			}
			catch (...) { work->error = -EIO; }
			// Commit once, including a prefix followed by a fault, interruption,
			// source refusal or observed cancellation. Positional completion never
			// changes the shared offset. A zero-progress error leaves both outputs intact.
			prepared.commit();
			if (work->transferred) work->error = 0;
		});
		if (!submission.completed()) {
			if (int error = publicationStatus(*this, *result, nullptr)) return error;
		}
		auto completed = std::move(submission).completion();
		if (result->error) return result->error;
		transferred = result->transferred;
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	catch (const std::system_error& error) {
		return error.code().value() > 0 ? -error.code().value() : -EIO;
	}
}
