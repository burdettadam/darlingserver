#include <darlingserver/process.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/recorded-dirent.h>
#include <darlingserver/thread.hpp>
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

int Process::_directoryFilesystemPublicationStatusLocked(const ProcessOperation& operation) const {
	if (int error = _readonlyFilesystemPublicationStatusLocked(operation)) return error;
	if (_architecture != Architecture::x86_64 || !_imageMemory) return -EOPNOTSUPP;
	return _imageMemory->matches(eternalID(), operation.imageSequence) ? 0 : -ESTALE;
}

int Process::_seekFilesystemDirectory(const ProcessOperation& operation, int64_t offset,
	SeekOrigin origin, uint64_t& position, bool publishedOwner) {
	if (!operation.directoryDescription || !operation.session || !operation.thread) return -ENOTDIR;
	DirectoryOpenDescription::PreparedOperation prepared(*operation.directoryDescription);
	uint64_t candidate = 0;
	if (int error = prepared.seek(operation.session->authority, operation.object, offset, origin, candidate)) return error;
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(operation.thread->_rwlock, std::defer_lock);
	std::lock(lock, threadLock);
	int error = publishedOwner ? _directoryFilesystemPublicationStatusLocked(operation) :
		_filesystemPublicationStatusLocked(operation);
	if (error) return error;
	if (_architecture != Architecture::x86_64) return -EOPNOTSUPP;
	if ((error = prepared.commit())) return error;
	position = candidate;
	return 0;
}

int Process::_enumerateFilesystemToMemory(ProcessOperation operation,
	std::shared_ptr<const RetainedImageMemory> image, uint64_t destination, uint64_t requested,
	uint64_t baseAddress, uint32_t layout, uint64_t& transferred, FD capturedDescriptor, bool publishedOwner) {
	if (!operation.directoryDescription || !operation.session || !operation.thread) return -ENOTDIR;
	if (!image || !image->matches(eternalID(), operation.imageSequence)) return -ESTALE;
	if (!requested || requested > INT64_MAX ||
		(layout != DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY &&
		 layout != DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE)) return -EINVAL;
	struct Work {
		ProcessOperation operation;
		std::shared_ptr<const RetainedImageMemory> image;
		FD capturedDescriptor;
		const uint64_t destination, requested, baseAddress;
		const uint32_t layout;
		const bool publishedOwner;
		uint64_t transferred = 0;
		int error = -EIO;
	};
	// The submission owns every selected input while this stateless check runs
	// either in the accepted callback or in the caller after domain refusal.
	auto publicationStatus = [](Process& process, const Work& work,
		const BlockingCancellation* cancellation) {
		std::shared_lock lock(process._rwlock, std::defer_lock);
		std::shared_lock threadLock(work.operation.thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		int error = work.publishedOwner ?
			process._directoryFilesystemPublicationStatusLocked(work.operation) :
			process._filesystemPublicationStatusLocked(work.operation);
		if (!error && process._architecture != Architecture::x86_64) error = -EOPNOTSUPP;
		if (!error && (!work.image->matches(process.eternalID(), work.operation.imageSequence) ||
			(work.publishedOwner && process._imageMemory != work.image))) error = -ESTALE;
		const bool requested = cancellation && cancellation->cancellationRequested();
		if (!error && requested &&
			(cancellation->cancellationReasons() & retiredCallerReasons)) error = -ESRCH;
		return error;
	};
	try {
		auto owner = std::make_shared<Work>(Work{std::move(operation), std::move(image), std::move(capturedDescriptor),
			destination, requested, baseAddress, layout, publishedOwner});
		auto* result = owner.get();
		BlockingWorkOptions options;
		options.provenance.processIdentity = eternalID();
		options.provenance.threadIdentity = result->operation.threadIdentity;
		options.provenance.imageSequence = result->operation.imageSequence;
		options.provenance.execSequence = result->operation.execSequence;
		options.provenance.phase = BlockingWorkPhase::ImageOperation;
		options.provenance.kind = BlockingWorkKind::DirectoryRead;
		options.cancellationDomain = result->operation.blockingDomain;
		auto submission = Thread::submitBlocking(std::move(options),
			[process = shared_from_this(), work = std::move(owner), publicationStatus](const BlockingCancellation& cancellation) {
			auto status = [&] { return publicationStatus(*process, *work, &cancellation); };
			if ((work->error = status())) return;
			NativeWorkContext context([cancellation]() noexcept { return cancellation.retirementRequested(); });
			DirectoryOpenDescription::PreparedOperation prepared(context, *work->operation.directoryDescription);
			if ((work->error = Process::_nativeWorkStatus(prepared.admission(), status()))) return;
			auto validDestination = [](uint64_t address, size_t length) {
				constexpr uint64_t maximum = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
				return address <= maximum && address <= std::numeric_limits<uintptr_t>::max() &&
					length <= maximum - address;
			};
			std::vector<uint8_t> bytes;
			if ((work->error = status())) return;
			const auto source = prepared.prepare(context, work->operation.session->authority,
				work->operation.object, work->layout, work->requested, bytes);
			if ((work->error = Process::_nativeWorkStatus(source, status()))) return;
			if (!validDestination(work->baseAddress, sizeof(uint64_t)) ||
				(!bytes.empty() && !validDestination(work->destination, bytes.size()))) {
				work->error = -EFAULT; return;
			}
			uint8_t base[sizeof(uint64_t)]{};
			darling_recorded_dirent_store(base, prepared._begin, sizeof(base));
			if ((work->error = status())) return;
			// No Process/Thread lock crosses destination writes. A failed or
			// short record batch leaves basep and directory position unchanged.
			const auto records = bytes.empty() ? RetainedImageMemory::Delivery{} :
				work->image->deliver(static_cast<uintptr_t>(work->destination), bytes);
			if ((work->error = prepared.acceptRecords(records.transferred, records.error))) return;
			if ((work->error = status())) return;
			const auto cookie = work->image->deliver(static_cast<uintptr_t>(work->baseAddress), base, sizeof(base));
			if ((work->error = prepared.acceptBase(cookie.transferred, cookie.error))) return;
			// Exact data and basep acceptance is the commit boundary. No later
			// cancellation check may undo it. The lock stays owned and this final
			// step cannot allocate, block on another lock or perform I/O.
			if ((work->error = prepared.commit())) return;
			work->transferred = bytes.size();
		});
		if (!submission.completed()) {
			if (int error = publicationStatus(*this, *result, nullptr)) return error;
		}
		// Still-current refusal has no guest errno. Keep the compatibility
		// exception and consume worker results only after completed ownership.
		auto completed = std::move(submission).completion();
		if (result->error) return result->error;
		transferred = result->transferred;
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	catch (const std::system_error& error) { return error.code().value() > 0 ? -error.code().value() : -EIO; }
}
