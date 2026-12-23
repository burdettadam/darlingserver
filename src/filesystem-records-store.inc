// Native record publication and recovery. The codec owns record interpretation.
// Included by filesystem-records.cpp in the Records namespace.

namespace {
bool sameFile(const struct stat& a, const struct stat& b) {
	return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}
bool stable(const struct stat& a, const struct stat& b) {
	return sameFile(a, b) && a.st_mode == b.st_mode && a.st_uid == b.st_uid && a.st_gid == b.st_gid &&
		a.st_nlink == b.st_nlink && a.st_size == b.st_size &&
		a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec &&
		a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}
// The same private backing contract must hold at read and publication.
bool privateRecord(const struct stat& value) {
	return S_ISREG(value.st_mode) && value.st_uid == geteuid() &&
		(value.st_mode & 07777) == 0600 && value.st_nlink == 1 &&
		value.st_size >= 0 && uint64_t(value.st_size) <= maxBytes;
}
// The codec's final 32 bytes are a verified SHA-256 of its canonical data.
// Use the independently retained expected digest, not the checksum supplied
// by the currently named file. Streaming pread keeps memory bounded and
// does not disturb the native file offset.
int verifyRecordBytes(int fd, const struct stat& before, const std::array<uint8_t, 32>& expected) {
	if (!privateRecord(before) || before.st_size < static_cast<off_t>(expected.size())) return -ESTALE;
	std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
	if (!context) return -ENOMEM;
	if (EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) != 1) return -EIO;
	std::array<uint8_t, 16384> buffer{};
	off_t offset = 0, length = before.st_size - static_cast<off_t>(expected.size());
	while (offset < length) {
		auto requested = static_cast<size_t>(std::min<off_t>(length - offset, buffer.size()));
		ssize_t count = pread(fd, buffer.data(), requested, offset);
		if (count < 0 && errno == EINTR) continue;
		if (count <= 0) return count < 0 ? -errno : -ESTALE;
		if (EVP_DigestUpdate(context.get(), buffer.data(), count) != 1) return -EIO;
		offset += count;
	}
	std::array<uint8_t, 32> trailer{}, actual{};
	size_t used = 0;
	while (used < trailer.size()) {
		ssize_t count = pread(fd, trailer.data() + used, trailer.size() - used, length + static_cast<off_t>(used));
		if (count < 0 && errno == EINTR) continue;
		if (count <= 0) return count < 0 ? -errno : -ESTALE;
		used += count;
	}
	unsigned actualSize = 0;
	if (EVP_DigestFinal_ex(context.get(), actual.data(), &actualSize) != 1 || actualSize != actual.size()) return -EIO;
	struct stat after{};
	if (fstat(fd, &after) < 0) return -errno;
	return stable(before, after) && privateRecord(after) && trailer == expected && actual == expected ? 0 : -ESTALE;
}
std::array<uint8_t, 32> encodedChecksum(const std::vector<uint8_t>& bytes) {
	std::array<uint8_t, 32> result{};
	std::copy_n(bytes.end() - result.size(), result.size(), result.begin());
	return result;
}
int directoryContents(int fd, bool fresh, bool pendingAllowed = false) {
	FD copy(openat(fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (copy.fd() < 0) return -errno;
	int raw = copy.extract();
	DIR* directory = fdopendir(raw);
	if (!directory) { int error = -errno; close(raw); return error; }
	int result = 0;
	errno = 0;
	while (auto* item = readdir(directory)) {
		if (!strcmp(item->d_name, ".") || !strcmp(item->d_name, "..")) continue;
		if (fresh || (strcmp(item->d_name, "records") &&
			(!pendingAllowed || strcmp(item->d_name, "records.pending")))) { result = -EUCLEAN; break; }
		errno = 0;
	}
	if (!result && errno) result = -errno;
	closedir(directory);
	return result;
}
}

int Store::openAt(int borrowedDirectory, bool fresh, std::shared_ptr<Faults> faults, Store& output) {
	if (geteuid() == 0) return -EPERM;
	struct stat before{}, after{};
	if (fstat(borrowedDirectory, &before) < 0) return -errno;
	Store candidate;
	candidate._directory = FD(openat(borrowedDirectory, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (candidate._directory.fd() < 0 || fstat(candidate._directory.fd(), &after) < 0) return -errno;
	if (!sameFile(before, after) || !S_ISDIR(after.st_mode) || after.st_uid != geteuid() || (after.st_mode & 07777) != 0700) return -EPERM;
	if (flock(candidate._directory.fd(), LOCK_EX | LOCK_NB) < 0) return -errno;
	candidate._device = after.st_dev;
	candidate._inode = after.st_ino;
	candidate._owner = after.st_uid;
	candidate._group = after.st_gid;
	int error = candidate.directoryStatus(); if (error) return error;
	error = directoryContents(candidate._directory.fd(), fresh); if (error) return error;
	candidate._faults = std::move(faults); output = std::move(candidate); return 0;
}
int Store::directoryStatus() const {
	if (_directory.fd() < 0) return -EBADF;
	if (!_owner || geteuid() != _owner) return -EPERM;
	struct stat current{};
	if (fstat(_directory.fd(), &current) < 0) return -errno;
	// Directory timestamps and link count can change during an atomic
	// publication; the stable native identity, owner and private mode cannot.
	if (!S_ISDIR(current.st_mode) || current.st_dev != _device ||
		current.st_ino != _inode || current.st_uid != _owner ||
		current.st_gid != _group || (current.st_mode & 07777) != 0700) return -ESTALE;
	return 0;
}
int Store::fault(FaultPoint point) const noexcept { return _faults ? _faults->at(point) : 0; }
int Store::read(Snapshot& output) {
	try {
		int error = directoryStatus(); if (error) return error;
		error = directoryContents(_directory.fd(), false); if (error) return error;
		FD file(openat(_directory.fd(), "records", O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
		if (file.fd() < 0) return -errno;
		struct stat before{}, after{}, named{};
		if (fstat(file.fd(), &before) < 0) return -errno;
		if (!privateRecord(before)) return -EPERM;
		if (_current.fd() >= 0) {
			struct stat retained{};
			if (fstat(_current.fd(), &retained) < 0) return -errno;
			if (!_currentObservation || !privateRecord(retained) || !stable(retained, before) ||
				!stable(_currentObservation->native, before)) return -ESTALE;
		}
		std::vector<uint8_t> bytes(before.st_size); size_t used = 0;
		while (used < bytes.size()) {
			ssize_t count = ::read(file.fd(), bytes.data() + used, bytes.size() - used);
			if (count < 0 && errno == EINTR) continue;
			if (count <= 0) return count < 0 ? -errno : -EIO;
			used += count;
		}
		uint8_t extra;
		if (::read(file.fd(), &extra, 1) != 0 || fstat(file.fd(), &after) < 0 || !stable(before, after) ||
			fstatat(_directory.fd(), "records", &named, AT_SYMLINK_NOFOLLOW) < 0 ||
			!privateRecord(named) || !stable(after, named)) return -ESTALE;
		Snapshot candidate; error = decode(bytes, candidate); if (error) return error;
		auto checksum = encodedChecksum(bytes);
		if (_currentObservation && _currentObservation->checksum != checksum) return -ESTALE;
		if ((error = directoryStatus()) || (error = directoryContents(_directory.fd(), false))) return error;
		if (fstat(file.fd(), &after) < 0 ||
			fstatat(_directory.fd(), "records", &named, AT_SYMLINK_NOFOLLOW) < 0 ||
			!privateRecord(after) || !privateRecord(named) ||
			!stable(before, after) || !stable(after, named)) return -ESTALE;
		_current = std::move(file); _currentObservation = Observation{after, checksum};
		output = std::move(candidate); return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}
int Store::publish(const Snapshot& snapshot) {
	_publicationRenamed = false;
	int error = directoryStatus(); if (error) return error;
	error = directoryContents(_directory.fd(), false); if (error) return error;
	std::vector<uint8_t> bytes; error = encode(snapshot, bytes); if (error) return error;
	const auto checksum = encodedChecksum(bytes);
	struct stat name{}, held{}, activeBefore{};
	if (_current.fd() >= 0) {
		if (fstat(_current.fd(), &held) < 0 || fstatat(_directory.fd(), "records", &name, AT_SYMLINK_NOFOLLOW) < 0) return -errno;
		if (!_currentObservation || !privateRecord(held) || !privateRecord(name) || !stable(held, name) ||
			!stable(_currentObservation->native, held)) return -ESTALE;
		if ((error = verifyRecordBytes(_current.fd(), held, _currentObservation->checksum))) return error;
		activeBefore = held;
	} else {
		if (fstatat(_directory.fd(), "records", &name, AT_SYMLINK_NOFOLLOW) == 0) return -EEXIST;
		if (errno != ENOENT) return -errno;
	}
	if ((error = directoryStatus()) || (error = directoryContents(_directory.fd(), false))) return error;
	FD pending(openat(_directory.fd(), "records.pending", O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
	if (pending.fd() < 0) return -errno;
	if (fchmod(pending.fd(), 0600) < 0) return -errno;
	size_t used = 0;
	while (used < bytes.size()) {
		error = fault(FaultPoint::RecordWrite); if (error) return error;
		ssize_t count = write(pending.fd(), bytes.data() + used, std::min<size_t>(4096, bytes.size() - used));
		if (count < 0 && errno == EINTR) continue;
		if (count <= 0) return count < 0 ? -errno : -EIO;
		used += count;
	}
	if ((error = fault(FaultPoint::RecordWritten)) || (error = fault(FaultPoint::RecordSync))) return error;
	if (fsync(pending.fd()) < 0) return -errno;
	if (fstat(pending.fd(), &held) < 0 || fstatat(_directory.fd(), "records.pending", &name, AT_SYMLINK_NOFOLLOW) < 0) return -errno;
	if (!privateRecord(held) || !privateRecord(name) || !stable(held, name) ||
		static_cast<uint64_t>(held.st_size) != bytes.size()) return -ESTALE;
	if ((error = fault(FaultPoint::RecordRename))) return error;
	// Recheck the private directory and both named objects after the sync
	// boundary. In particular, do not overwrite a substituted active name.
	if ((error = directoryStatus()) || (error = directoryContents(_directory.fd(), false, true))) return error;
	struct stat pendingNow{}, pendingNamed{};
	if (fstat(pending.fd(), &pendingNow) < 0 ||
		fstatat(_directory.fd(), "records.pending", &pendingNamed, AT_SYMLINK_NOFOLLOW) < 0) return -errno;
	if (!privateRecord(pendingNow) || !privateRecord(pendingNamed) ||
		!stable(held, pendingNow) || !stable(pendingNow, pendingNamed)) return -ESTALE;
	if ((error = verifyRecordBytes(pending.fd(), pendingNow, checksum))) return error;
	if (_current.fd() >= 0) {
		struct stat active{}, activeNamed{};
		if (fstat(_current.fd(), &active) < 0 ||
			fstatat(_directory.fd(), "records", &activeNamed, AT_SYMLINK_NOFOLLOW) < 0) return -errno;
		if (!privateRecord(active) || !privateRecord(activeNamed) || !stable(activeBefore, active) || !stable(active, activeNamed)) return -ESTALE;
	} else {
		if (fstatat(_directory.fd(), "records", &name, AT_SYMLINK_NOFOLLOW) == 0) return -EEXIST;
		if (errno != ENOENT) return -errno;
	}
	// Hashing the candidate may be lengthy. Check named membership and
	// identity again at the final boundary, rather than treating the earlier
	// descriptor verification as proof that the pending name stayed put.
	if ((error = directoryStatus()) || (error = directoryContents(_directory.fd(), false, true))) return error;
	if (fstat(pending.fd(), &held) < 0 ||
		fstatat(_directory.fd(), "records.pending", &name, AT_SYMLINK_NOFOLLOW) < 0) return -errno;
	if (!privateRecord(held) || !privateRecord(name) || !stable(pendingNow, held) ||
		!stable(held, name)) return -ESTALE;
	if (renameat(_directory.fd(), "records.pending", _directory.fd(), "records") < 0) return -errno;
	_publicationRenamed = true;
	_current = std::move(pending);
	_currentObservation.reset();
	if ((error = fault(FaultPoint::RecordRenamed)) || (error = fault(FaultPoint::StoreSync))) return error;
	if (fsync(_directory.fd()) < 0) return -errno;
	if ((error = directoryStatus()) || (error = directoryContents(_directory.fd(), false))) return error;
	struct stat published{}, publishedName{};
	if (fstat(_current.fd(), &published) < 0 ||
		fstatat(_directory.fd(), "records", &publishedName, AT_SYMLINK_NOFOLLOW) < 0) return -errno;
	// Rename can update ctime. Compare identity, private shape, data size
	// and mtime with the synced candidate, then compare the final name.
	if (!privateRecord(published) || !privateRecord(publishedName) ||
		!sameFile(pendingNow, published) || pendingNow.st_size != published.st_size ||
		pendingNow.st_gid != published.st_gid ||
		pendingNow.st_mtim.tv_sec != published.st_mtim.tv_sec ||
		pendingNow.st_mtim.tv_nsec != published.st_mtim.tv_nsec ||
		!stable(published, publishedName)) return -ESTALE;
	if ((error = verifyRecordBytes(_current.fd(), published, checksum))) return error;
	if ((error = directoryStatus()) || (error = directoryContents(_directory.fd(), false))) return error;
	if (fstat(_current.fd(), &held) < 0 ||
		fstatat(_directory.fd(), "records", &name, AT_SYMLINK_NOFOLLOW) < 0) return -errno;
	if (!privateRecord(held) || !privateRecord(name) || !stable(published, held) ||
		!stable(held, name)) return -ESTALE;
	_currentObservation = Observation{held, checksum};
	return 0;
}
