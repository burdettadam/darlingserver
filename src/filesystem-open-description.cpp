#include <darlingserver/filesystem-open-description.hpp>
#include <algorithm>
#include <cerrno>
#include <limits>
#include <new>

using namespace DarlingServer::Filesystem;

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
	_description(description), _lock(description._mutex),
	_offset(description._offset), _flags(description._flags) {}

int RegularOpenDescription::PreparedOperation::prepareRead(size_t size, std::vector<uint8_t>& output) {
	if (_kind != Kind::Empty) return -EBUSY;
	int error = _description._authority.read(_description._object, _offset, size, output);
	if (!error) {
		_availableRead = output.size();
		_kind = Kind::ReadPending;
	}
	return error;
}

int RegularOpenDescription::PreparedOperation::acceptRead(size_t transferred) noexcept {
	if (_kind != Kind::ReadPending || transferred > _availableRead) return -EINVAL;
	// Authority checked the full requested range before publishing these bytes.
	_offset += transferred;
	_kind = Kind::ReadAccepted;
	return 0;
}

void RegularOpenDescription::PreparedOperation::commit() noexcept {
	_description._offset = _offset;
	_description._flags = _flags;
}

RegularOpenDescription::CountedReadOperation::CountedReadOperation(
	RegularOpenDescription& description, bool positional, uint64_t offset):
	_description(description), _lock(description._mutex), _positional(positional),
	_offset(positional ? offset : description._offset) {}

int RegularOpenDescription::CountedReadOperation::prepareChunk(size_t size, std::vector<uint8_t>& output) {
	if (_remaining) return -EBUSY;
	constexpr uint64_t maximum = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
	if (_offset > maximum) return -EOVERFLOW;
	// A large request may reach EOF before the representable offset boundary.
	// At the maximum offset, every representable regular file is already EOF.
	size = static_cast<size_t>(std::min<uint64_t>(size, maximum - _offset));
	if (int error = _description._authority.read(_description._object, _offset, size, output)) return error;
	_remaining = output.size();
	return 0;
}

int RegularOpenDescription::CountedReadOperation::acceptDelivery(size_t transferred) noexcept {
	if (transferred > _remaining) return -EINVAL;
	_offset += transferred;
	_remaining -= transferred;
	return 0;
}

void RegularOpenDescription::CountedReadOperation::commit() noexcept {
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
	if (!_description._object) return -EBADF;
	output = {_offset, _description._access, _flags};
	return 0;
}

int RegularOpenDescription::PreparedOperation::setFlags(DescriptionFlags flags) {
	if (_kind == Kind::ReadPending || _kind == Kind::ReadAccepted) return -EBUSY;
	if (flags != DescriptionFlags::None && flags != DescriptionFlags::Append) return -EINVAL;
	if (!_description._object) return -EBADF;
	_flags = flags;
	_kind = Kind::OtherMutation;
	return 0;
}
