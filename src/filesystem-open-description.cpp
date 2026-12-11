#include <darlingserver/filesystem-open-description.hpp>
#include <darlingserver/recorded-dirent.h>
#include <algorithm>
#include <cerrno>
#include <limits>
#include <new>

using namespace DarlingServer::Filesystem;
using DarlingServer::NativeWorkContext;
using DarlingServer::NativeWorkOutcome;

DirectoryOpenDescription::PreparedOperation::PreparedOperation(DirectoryOpenDescription& description):
	PreparedOperation(NativeWorkContext(), description) {}

DirectoryOpenDescription::PreparedOperation::PreparedOperation(const NativeWorkContext& work,
	DirectoryOpenDescription& description):
	_description(description), _lock(description._mutex, std::defer_lock), _admission(work.lock(_lock)) {
	if (_admission.succeeded()) _begin = _next = description._position;
}

int DirectoryOpenDescription::PreparedOperation::_readyStatus() const noexcept {
	if (_admission.succeeded() && _lock.owns_lock()) return 0;
	return _admission.error ? _admission.error : -EBADF;
}

int DirectoryOpenDescription::PreparedOperation::prepare(FilesystemAuthority& authority,
	const RecordedReference& object, uint32_t layout, uint64_t requested, std::vector<uint8_t>& output) {
	if (int error = _readyStatus()) return error;
	return prepare(NativeWorkContext(), authority, object, layout, requested, output).error;
}

NativeWorkOutcome DirectoryOpenDescription::PreparedOperation::prepare(const NativeWorkContext& work,
	FilesystemAuthority& authority, const RecordedReference& object, uint32_t layout, uint64_t requested,
	std::vector<uint8_t>& output) {
	if (!_admission.succeeded()) return _admission;
	if (int error = _readyStatus()) return {error};
	auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	if (_stage != Stage::Empty || !requested || requested > INT64_MAX ||
		(layout != DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY &&
		 layout != DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE)) return {-EINVAL};
	const size_t capacity = static_cast<size_t>(std::min<uint64_t>(requested,
		DSERVER_READONLY_FILESYSTEM_DIRECTORY_BATCH_LIMIT));
	const size_t minimum = layout == DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY ? 12 : 24;
	std::vector<ReadonlyDirectoryEntry> entries;
	uint64_t total = 0;
	outcome = authority.directoryEntries(work, object, _begin, capacity / minimum, entries, total);
	if (!outcome.succeeded()) return outcome;
	if (total >= _description._issuedCookies.size()) return {-EOVERFLOW};
	std::vector<uint8_t> candidate;
	if (!entries.empty()) candidate.reserve(capacity);
	uint64_t next = _begin;
	for (const auto& value : entries) {
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		darling_recorded_dirent entry{value.fileId, next + 1, static_cast<uint32_t>(value.kind),
			value.name.size(), reinterpret_cast<const uint8_t*>(value.name.data())};
		size_t size = 0;
		int error = darling_recorded_dirent_size(layout, &entry, &size);
		if (error) return {error == DARLING_RECORDED_DIRENT_OVERFLOW ? -EOVERFLOW : -EIO};
		if (size > capacity - candidate.size()) break;
		const size_t offset = candidate.size();
		candidate.resize(offset + size);
		size_t written = 0;
		if (darling_recorded_dirent_encode(layout, &entry, candidate.data() + offset, size, &written) ||
			written != size) return {-EIO};
		++next;
	}
	if (candidate.empty() && _begin != total) return {-EINVAL};
	outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	_expectedBytes = candidate.size(); _layout = layout; _next = next;
	_stage = Stage::RecordsPrepared;
	output.swap(candidate);
	return {};
}

int DirectoryOpenDescription::PreparedOperation::seek(FilesystemAuthority& authority,
	const RecordedReference& object, int64_t offset, SeekOrigin origin, uint64_t& output) {
	if (int error = _readyStatus()) return error;
	return seek(NativeWorkContext(), authority, object, offset, origin, output).error;
}

NativeWorkOutcome DirectoryOpenDescription::PreparedOperation::seek(const NativeWorkContext& work,
	FilesystemAuthority& authority, const RecordedReference& object, int64_t offset, SeekOrigin origin,
	uint64_t& output) {
	if (!_admission.succeeded()) return _admission;
	if (int error = _readyStatus()) return {error};
	auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	if (_stage != Stage::Empty || offset < 0 ||
		(origin != SeekOrigin::Begin && origin != SeekOrigin::Current) ||
		(origin == SeekOrigin::Current && offset)) return {-EINVAL};
	const uint64_t next = origin == SeekOrigin::Begin ? static_cast<uint64_t>(offset) : _begin;
	if (next >= _description._issuedCookies.size() ||
		(origin == SeekOrigin::Begin && !_description._issuedCookies.test(next))) return {-EINVAL};
	std::vector<ReadonlyDirectoryEntry> unused;
	uint64_t total = 0;
	outcome = authority.directoryEntries(work, object, next, 0, unused, total);
	if (!outcome.succeeded()) return outcome;
	outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	_next = next; _stage = Stage::SeekPrepared;
	output = next;
	return {};
}

int DirectoryOpenDescription::PreparedOperation::acceptRecords(size_t transferred, int error) noexcept {
	if (int status = _readyStatus()) return status;
	if (_stage != Stage::RecordsPrepared) return -EINVAL;
	if (error || transferred != _expectedBytes) { _stage = Stage::Failed; return -EFAULT; }
	_stage = Stage::RecordsAccepted;
	return 0;
}

int DirectoryOpenDescription::PreparedOperation::acceptBase(size_t transferred, int error) noexcept {
	if (int status = _readyStatus()) return status;
	if (_stage != Stage::RecordsAccepted) return -EINVAL;
	if (error || transferred != sizeof(uint64_t)) { _stage = Stage::Failed; return -EFAULT; }
	_stage = Stage::BaseAccepted;
	return 0;
}

int DirectoryOpenDescription::PreparedOperation::commit() noexcept {
	if (int error = _readyStatus()) return error;
	// Both exact deliveries have already been accepted. A later stop cannot
	// split their cursor/cookie commit or turn completed delivery into failure.
	if (_stage == Stage::SeekPrepared) {
		_description._issuedCookies.set(_next);
	} else if (_stage == Stage::BaseAccepted) {
		_description._issuedCookies.set(_begin);
		if (_layout == DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE)
			for (uint64_t cookie = _begin + 1; cookie <= _next; ++cookie)
				_description._issuedCookies.set(cookie);
	} else return -EINVAL;
	_description._position = _next;
	_stage = Stage::Committed;
	return 0;
}

RegularOpenDescription::RegularOpenDescription(FilesystemAuthority authority, DataAccess access):
	_authority(std::move(authority)), _access(access) {}

int RegularOpenDescription::prepare(FilesystemAuthority authority, DataAccess access,
	std::shared_ptr<RegularOpenDescription>& output) {
	if (access != DataAccess::Read && access != DataAccess::Write && access != DataAccess::ReadWrite) return -EINVAL;
	try {
		std::shared_ptr<RegularOpenDescription> candidate(new RegularOpenDescription(std::move(authority), access));
		output = std::move(candidate);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

void RegularOpenDescription::bind(const RecordedReference& object) noexcept { _object = object; }

int RegularOpenDescription::read(size_t size, std::vector<uint8_t>& output) {
	PreparedOperation operation(*this);
	int error = operation.prepareRead(size, output);
	if (!error) error = operation.acceptRead(output.size());
	if (!error) operation.commit();
	return error;
}

RegularOpenDescription::PreparedOperation::PreparedOperation(RegularOpenDescription& description):
	PreparedOperation(NativeWorkContext(), description) {}

RegularOpenDescription::PreparedOperation::PreparedOperation(const NativeWorkContext& work,
	RegularOpenDescription& description):
	_description(description), _lock(description._mutex, std::defer_lock), _admission(work.lock(_lock)) {
	if (_admission.succeeded()) { _offset = description._offset; _flags = description._flags; }
}

int RegularOpenDescription::PreparedOperation::_readyStatus() const noexcept {
	if (_admission.succeeded() && _lock.owns_lock()) return 0;
	return _admission.error ? _admission.error : -EBADF;
}

int RegularOpenDescription::PreparedOperation::prepareRead(size_t size, std::vector<uint8_t>& output) {
	if (int error = _readyStatus()) return error;
	return prepareRead(NativeWorkContext(), size, output).error;
}

NativeWorkOutcome RegularOpenDescription::PreparedOperation::prepareRead(const NativeWorkContext& work,
	size_t size, std::vector<uint8_t>& output) {
	if (!_admission.succeeded()) return _admission;
	if (int error = _readyStatus()) return {error};
	auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	if (_kind != Kind::Empty) return {-EBUSY};
	outcome = _description._authority.read(work, _description._object, _offset, size, output);
	if (outcome.succeeded()) {
		_availableRead = output.size();
		_kind = Kind::ReadPending;
	}
	return outcome;
}

int RegularOpenDescription::PreparedOperation::acceptRead(size_t transferred) noexcept {
	if (int error = _readyStatus()) return error;
	if (_kind != Kind::ReadPending || transferred > _availableRead) return -EINVAL;
	// Authority checked the full requested range before publishing these bytes.
	_offset += transferred;
	_kind = Kind::ReadAccepted;
	return 0;
}

void RegularOpenDescription::PreparedOperation::commit() noexcept {
	if (_readyStatus()) return;
	_description._offset = _offset;
	_description._flags = _flags;
}

RegularOpenDescription::CountedReadOperation::CountedReadOperation(
	RegularOpenDescription& description, bool positional, uint64_t offset):
	CountedReadOperation(NativeWorkContext(), description, positional, offset) {}

RegularOpenDescription::CountedReadOperation::CountedReadOperation(const NativeWorkContext& work,
	RegularOpenDescription& description, bool positional, uint64_t offset):
	_description(description), _lock(description._mutex, std::defer_lock), _admission(work.lock(_lock)),
	_positional(positional) {
	if (_admission.succeeded()) _offset = positional ? offset : description._offset;
}

int RegularOpenDescription::CountedReadOperation::_readyStatus() const noexcept {
	if (_admission.succeeded() && _lock.owns_lock()) return 0;
	return _admission.error ? _admission.error : -EBADF;
}

int RegularOpenDescription::CountedReadOperation::prepareChunk(size_t size, std::vector<uint8_t>& output) {
	if (int error = _readyStatus()) return error;
	return prepareChunk(NativeWorkContext(), size, output).error;
}

NativeWorkOutcome RegularOpenDescription::CountedReadOperation::prepareChunk(const NativeWorkContext& work,
	size_t size, std::vector<uint8_t>& output) {
	if (!_admission.succeeded()) return _admission;
	if (int error = _readyStatus()) return {error};
	auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
	if (_remaining) return {-EBUSY};
	constexpr uint64_t maximum = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
	if (_offset > maximum) return {-EOVERFLOW};
	// A large request may reach EOF before the representable offset boundary.
	// At the maximum offset, every representable regular file is already EOF.
	size = static_cast<size_t>(std::min<uint64_t>(size, maximum - _offset));
	outcome = _description._authority.read(work, _description._object, _offset, size, output);
	if (!outcome.succeeded()) return outcome;
	_remaining = output.size();
	return {};
}

int RegularOpenDescription::CountedReadOperation::acceptDelivery(size_t transferred) noexcept {
	if (int error = _readyStatus()) return error;
	if (transferred > _remaining) return -EINVAL;
	_offset += transferred;
	_remaining -= transferred;
	return 0;
}

void RegularOpenDescription::CountedReadOperation::commit() noexcept {
	if (_readyStatus()) return;
	// A stop in a later chunk does not erase the prefix already delivered.
	if (!_positional) _description._offset = _offset;
}

CountedWriteOutcome RegularOpenDescription::write(const OperationCredentials& credentials, const std::vector<uint8_t>& bytes) {
	std::lock_guard lock(_mutex);
	auto outcome = _authority.writeCounted(_object, credentials, _offset,
		_flags == DescriptionFlags::Append ? WritePlacement::Append : WritePlacement::Offset, bytes);
	// Native progress remains progress if sync or record publication fails.
	// No reported bytes (including a zero-length append) preserves the cursor.
	if (outcome.transferred) _offset = outcome.startOffset + outcome.transferred;
	return outcome;
}

CountedWriteOutcome RegularOpenDescription::writeAt(const OperationCredentials& credentials, uint64_t offset,
	const std::vector<uint8_t>& bytes) {
	// The published grant/authority are immutable. Positional I/O ignores both
	// the shared cursor and virtual append flag; native O_APPEND is never set.
	return _authority.writeCounted(_object, credentials, offset, WritePlacement::Offset, bytes);
}

int RegularOpenDescription::seek(int64_t offset, SeekOrigin origin, uint64_t& output) {
	PreparedOperation operation(*this);
	int error = operation.seek(offset, origin, output);
	if (!error) operation.commit();
	return error;
}

int RegularOpenDescription::PreparedOperation::seek(int64_t offset, SeekOrigin origin, uint64_t& output) {
	if (int error = _readyStatus()) return error;
	if (_kind == Kind::ReadPending || _kind == Kind::ReadAccepted) return -EBUSY;
	if (origin != SeekOrigin::Begin && origin != SeekOrigin::Current && origin != SeekOrigin::End) return -EINVAL;
	RecordedStatus status;
	int error = _description._authority.status(_description._object, status); if (error) return error;
	uint64_t base = origin == SeekOrigin::Begin ? 0 : origin == SeekOrigin::Current ? _offset : status.nativeSize;
	constexpr uint64_t maximum = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
	uint64_t next;
	if (offset < 0) {
		// Avoid negating INT64_MIN in signed arithmetic.
		uint64_t magnitude = static_cast<uint64_t>(-(offset + 1)) + 1;
		if (magnitude > base) return -EINVAL;
		next = base - magnitude;
	} else {
		uint64_t distance = static_cast<uint64_t>(offset);
		if (distance > maximum || base > maximum - distance) return -EOVERFLOW;
		next = base + distance;
	}
	if (next > maximum) return -EOVERFLOW;
	_offset = next;
	_kind = Kind::OtherMutation;
	output = next;
	return 0;
}

int RegularOpenDescription::status(OpenDescriptionStatus& output) const {
	std::lock_guard lock(_mutex);
	if (!_object) return -EBADF;
	output = {_offset, _access, _flags};
	return 0;
}

int RegularOpenDescription::setFlags(DescriptionFlags flags) {
	PreparedOperation operation(*this);
	int error = operation.setFlags(flags);
	if (!error) operation.commit();
	return error;
}

int RegularOpenDescription::PreparedOperation::status(OpenDescriptionStatus& output) const {
	if (int error = _readyStatus()) return error;
	if (!_description._object) return -EBADF;
	output = {_offset, _description._access, _flags};
	return 0;
}

int RegularOpenDescription::PreparedOperation::setFlags(DescriptionFlags flags) {
	if (int error = _readyStatus()) return error;
	if (_kind == Kind::ReadPending || _kind == Kind::ReadAccepted) return -EBUSY;
	if (flags != DescriptionFlags::None && flags != DescriptionFlags::Append) return -EINVAL;
	if (!_description._object) return -EBADF;
	_flags = flags;
	_kind = Kind::OtherMutation;
	return 0;
}
