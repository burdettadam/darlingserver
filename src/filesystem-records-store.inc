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
int directoryContents(int fd, bool fresh) {
	FD copy(openat(fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (copy.fd() < 0) return -errno;
	int raw = copy.extract();
	DIR* directory = fdopendir(raw);
	if (!directory) { int error = -errno; close(raw); return error; }
	int result = 0;
	errno = 0;
	while (auto* item = readdir(directory)) {
		if (!strcmp(item->d_name, ".") || !strcmp(item->d_name, "..")) continue;
		if (fresh || strcmp(item->d_name, "records")) { result = -EUCLEAN; break; }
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
	int error = directoryContents(candidate._directory.fd(), fresh); if (error) return error;
	candidate._faults = std::move(faults); output = std::move(candidate); return 0;
}
int Store::fault(FaultPoint point) const noexcept { return _faults ? _faults->at(point) : 0; }
int Store::read(Snapshot& output) {
	try {
		int error = directoryContents(_directory.fd(), false); if (error) return error;
		FD file(openat(_directory.fd(), "records", O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
		if (file.fd() < 0) return -errno;
		struct stat before{}, after{}, named{};
		if (fstat(file.fd(), &before) < 0) return -errno;
		if (!privateRecord(before)) return -EPERM;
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
		_current = std::move(file); output = std::move(candidate); return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}
int Store::publish(const Snapshot& snapshot) {
	_publicationRenamed = false;
	std::vector<uint8_t> bytes; int error = encode(snapshot, bytes); if (error) return error;
	struct stat name{}, held{};
	if (_current.fd() >= 0) {
		if (fstat(_current.fd(), &held) < 0 || fstatat(_directory.fd(), "records", &name, AT_SYMLINK_NOFOLLOW) < 0) return -errno;
		if (!privateRecord(held) || !privateRecord(name) || !stable(held, name)) return -ESTALE;
	} else {
		if (fstatat(_directory.fd(), "records", &name, AT_SYMLINK_NOFOLLOW) == 0) return -EEXIST;
		if (errno != ENOENT) return -errno;
	}
	FD pending(openat(_directory.fd(), "records.pending", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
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
	if (renameat(_directory.fd(), "records.pending", _directory.fd(), "records") < 0) return -errno;
	_publicationRenamed = true;
	_current = std::move(pending);
	if ((error = fault(FaultPoint::RecordRenamed)) || (error = fault(FaultPoint::StoreSync))) return error;
	return fsync(_directory.fd()) < 0 ? -errno : 0;
}
