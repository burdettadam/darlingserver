#include <darlingserver/process.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/server.hpp>
#include <darlingserver/filesystem-descriptor-lease.hpp>
#include <cerrno>
#include <limits>
#include <new>
#include <system_error>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;

ReadonlyDescriptorLease::~ReadonlyDescriptorLease() noexcept {
	// Process entry retirement and failed-publication unwinding happen after
	// native locks are released. The Server outlives its Processes/monitors.
	// Foreign writer holders must not keep a retired Process's reader alive.
	if (_registered) Server::sharedInstance().retireMonitor(std::move(_monitor));
}

int Process::_selectReadonlyFilesystem(const std::shared_ptr<Thread>& thread,
	const InertPipe::WriterIdentity* writer, ProcessOperation& output) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, nullptr, operation); error) return error;
	{
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _readonlyFilesystemPublicationStatusLocked(operation); error) return error;
		if (writer) {
			for (const auto& entry : operation.session->handles) {
				if (!entry.reserved && entry.lease && entry.lease->_pipe->matches(*writer)) {
					operation.object = entry.object;
					operation.description = entry.description;
					operation.lease = entry.lease;
					break;
				}
			}
			if (!operation.lease || !operation.object || !operation.description) return -EBADF;
		}
	}
	output = std::move(operation);
	return 0;
}

int Process::readonlyFilesystemStatus(const std::shared_ptr<Thread>& thread) {
	ProcessOperation operation;
	return _selectReadonlyFilesystem(thread, nullptr, operation);
}

int Process::readonlyFilesystemOpen(const std::shared_ptr<Thread>& thread, const std::string& absolutePath,
	FD& writer, ReadonlyDescriptorMetadata& metadata) {
	if (absolutePath.size() >= readonlyDescriptorPathCapacity) return -ENAMETOOLONG;
	if (absolutePath.empty() || absolutePath.front() != '/' || absolutePath.find('\0') != std::string::npos) return -EINVAL;
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystem(thread, nullptr, operation); error) return error;
	size_t slot; uint64_t serial;
	if (int error = _reserveDevelopmentHandle(operation, slot, serial); error) return error;

	FD pendingWriter;
	RecordedReference opened;
	RecordedStatus recorded;
	std::shared_ptr<RegularOpenDescription> description;
	std::shared_ptr<ReadonlyDescriptorLease> lease;
	int status = _prepareFilesystemOpen(operation, absolutePath, DataAccess::Read, nullptr, opened, description);
	try {
		if (!status) status = operation.session->authority.status(opened, recorded);
		if (!status && recorded.metadata.kind != Records::Kind::Regular) status = -EOPNOTSUPP;
		if (!status) {
			auto pipe = InertPipe::create(pendingWriter);
			lease = std::shared_ptr<ReadonlyDescriptorLease>(new ReadonlyDescriptorLease(std::move(pipe)));
			std::weak_ptr<Process> owner = shared_from_this();
			std::weak_ptr<ReadonlyDescriptorLease> weakLease = lease;
			lease->_monitor = std::make_shared<Monitor>(lease->_pipe->reader(), Monitor::Event::HangUp,
				false, false, [owner, weakLease](std::shared_ptr<Monitor>, Monitor::Event events) {
					if (!(events & Monitor::Event::HangUp)) return;
					auto process = owner.lock();
					auto retained = weakLease.lock();
					if (process && retained) process->_retireReadonlyFilesystemLease(retained);
				});
			Server::sharedInstance().addMonitor(lease->_monitor);
			lease->_registered = true;
		}
	} catch (const std::bad_alloc&) { status = -ENOMEM; }
	catch (const std::system_error& error) { status = -error.code().value(); }
	catch (const std::length_error&) { status = -EOVERFLOW; }

	DevelopmentHandle internal;
	// Every managed image completion retires transport leases. Native aliases'
	// individual CLOEXEC bits are not a promise of transport exec inheritance.
	status = _completeDevelopmentHandle(operation, slot, serial, std::move(opened), std::move(description),
		true, status, internal, lease);
	if (status) return status;
	ReadonlyDescriptorMetadata result{static_cast<uint32_t>(recorded.metadata.kind), recorded.metadata.uid,
		recorded.metadata.gid, recorded.metadata.mode, recorded.nativeSize, recorded.logicalLinks,
		recorded.metadata.contentRevision};
	writer = std::move(pendingWriter);
	metadata = result;
	return 0;
}

int Process::readonlyFilesystemReadAt(const std::shared_ptr<Thread>& thread, int capturedWriter,
	uint64_t offset, size_t requested, std::vector<uint8_t>& output) {
	if (requested > readonlyDescriptorReadLimit) return -EINVAL;
	constexpr uint64_t maximum = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
	if (offset > maximum || requested > maximum - offset) return -EOVERFLOW;
	InertPipe::WriterIdentity writer;
	if (int error = InertPipe::inspectWriter(capturedWriter, writer); error) return error;
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystem(thread, &writer, operation); error) return error;
	std::vector<uint8_t> bytes;
	try {
		if (int error = operation.session->authority.read(operation.object, offset, requested, bytes); error) return error;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	{
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		// Data is not copied to a remote mm. A changed Process/session/image or
		// revoked entry discards this private reply before it can be published.
		if (int error = _readonlyFilesystemPublicationStatusLocked(operation); error) return error;
		output.swap(bytes);
	}
	return 0;
}

void Process::_retireReadonlyFilesystemLease(const std::shared_ptr<ReadonlyDescriptorLease>& lease) {
	bool unreferenced = false;
	int status = lease->_pipe->unreferenced(unreferenced);
	if (status) throw std::system_error(-status, std::generic_category(), "Inspecting readonly descriptor lifetime");
	if (!unreferenced) return; // A queued event is only a hint; recheck the pipe.
	ProcessState::Entry retired;
	{
		std::unique_lock lock(_rwlock);
		if (!_developmentFilesystem) return;
		for (auto& entry : _developmentFilesystem->handles) {
			if (entry.lease == lease) {
				std::swap(retired, entry);
				break;
			}
		}
	}
	// Dropping the final entry/description/monitor can close native objects.
	// No Thread need remain alive, and no Process lock spans that retirement.
}
