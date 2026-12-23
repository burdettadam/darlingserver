// Native object binding and catalog I/O. The schema owns intended metadata.
// Included in the implementation's anonymous namespace.
int openResolved(int directory, const char* path, int flags, bool beneath) {
#if !defined(SYS_openat2)
	(void)directory; (void)path; (void)flags; (void)beneath;
	return -ENOSYS;
#elif !defined(RESOLVE_BENEATH) || !defined(RESOLVE_NO_SYMLINKS) || !defined(RESOLVE_NO_MAGICLINKS) || !defined(RESOLVE_NO_XDEV)
	(void)directory; (void)path; (void)flags; (void)beneath;
	return -ENOTSUP;
#else
	struct open_how how{};
	how.flags = flags | O_CLOEXEC | O_NOFOLLOW;
	how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
	if (beneath) how.resolve |= RESOLVE_BENEATH | RESOLVE_NO_XDEV;
	int fd = syscall(SYS_openat2, directory, path, &how, sizeof(how));
	return fd < 0 ? -errno : fd;
#endif
}

int pinDirectory(int borrowed, Object& output) {
	if (borrowed < 0) return -EBADF;
	int opened = openat(borrowed, ".", O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (opened < 0) return -errno;
	FD fd(opened);
	return Object::pin(fd.fd(), output);
}

bool sameObservation(const struct stat& a, const struct stat& b) {
	return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_size == b.st_size &&
		a.st_mode == b.st_mode && a.st_uid == b.st_uid && a.st_gid == b.st_gid &&
		a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec &&
		a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}

int readCatalog(int directory, const std::string& name, size_t& budget, std::string& bytes, bool protect) {
	int opened = openResolved(directory, name.c_str(), O_RDONLY | O_NONBLOCK, true);
	if (opened < 0) return opened;
	FD fd(opened);
	if (protect) {
		int error = ProtectedInstallation::object(fd.fd());
		if (error < 0) return error;
	}
	struct stat before{}, after{};
	if (fstat(fd.fd(), &before) < 0) return -errno;
	if (!S_ISREG(before.st_mode)) return -EINVAL;
	if (before.st_size < 0 || static_cast<uint64_t>(before.st_size) > budget) return -E2BIG;
	char buffer[16384];
	for (;;) {
		ssize_t count = read(fd.fd(), buffer, sizeof(buffer));
		if (count < 0) { if (errno == EINTR) continue; return -errno; }
		if (!count) break;
		if (static_cast<size_t>(count) > budget) return -E2BIG;
		budget -= count;
		bytes.append(buffer, count);
	}
	if (fstat(fd.fd(), &after) < 0) return -errno;
	if (!sameObservation(before, after) || static_cast<uint64_t>(after.st_size) != bytes.size()) return -ESTALE;
	return 0;
}

int catalogNames(int directory, std::vector<std::string>& names, bool& hasManifest, bool& hasPayloads) {
	// Every enumeration gets its own open description; the borrowed directory's
	// offset and the offset of any previous listing remain untouched.
	int opened = openat(directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (opened < 0) return -errno;
	DIR* raw = fdopendir(opened);
	if (!raw) { int error = -errno; close(opened); return error; }
	std::unique_ptr<DIR, int(*)(DIR*)> listing(raw, closedir);
	for (;;) {
		errno = 0;
		dirent* item = readdir(listing.get());
		if (!item) { if (errno) return -errno; break; }
		std::string name(item->d_name);
		if (name == "." || name == "..") continue;
		if (name == "generation.manifest") { hasManifest = true; continue; }
		if (name == "payloads.manifest") { hasPayloads = true; continue; }
		if (names.size() == InstallationDeclarations::maxCatalogs) return -E2BIG;
		if (name.size() <= 5 || name.compare(name.size() - 5, 5, ".json") ||
			!componentValid(name.substr(0, name.size() - 5))) return -EINVAL;
		names.push_back(std::move(name));
	}
	if (names.empty()) return -ENOENT;
	std::sort(names.begin(), names.end());
	return 0;
}

int bindObject(int lower, const Declaration& declaration, bool protect, Object& output) {
	Object candidate;
	int error;
	if (protect) {
		error = ProtectedInstallation::openObject(lower, declaration.path, candidate);
		if (error < 0) return error;
	} else {
		int opened = openResolved(lower, declaration.path.c_str(), O_PATH, true);
		if (opened < 0) return opened;
		FD fd(opened);
		error = Object::pin(fd.fd(), candidate);
		if (error < 0) return error;
	}
	NativeMetadata metadata{};
	error = candidate.metadata(metadata);
	if (error < 0) return error;
	const auto kind = declaration.kind;
	if ((kind == Declaration::Kind::File && !S_ISREG(metadata.mode)) ||
		(kind == Declaration::Kind::Directory && !S_ISDIR(metadata.mode)) ||
		(kind == Declaration::Kind::Symlink && !S_ISLNK(metadata.mode))) return -ESTALE;
	if (kind == Declaration::Kind::Symlink) {
		char target[4096];
		ssize_t length = readlinkat(candidate.descriptor(), "", target, sizeof(target));
		if (length < 0) return -errno;
		if (static_cast<size_t>(length) != declaration.target.size() ||
			std::memcmp(target, declaration.target.data(), length)) return -ESTALE;
	}
	output = std::move(candidate);
	return 0;
}

bool sameDeclaration(const Declaration& a, const Declaration& b) {
	// Aliases/components may have different literal names; the object must have
	// one explicit intended metadata view while both native references live.
	return a.kind == b.kind && a.uid == b.uid && a.gid == b.gid && a.mode == b.mode && a.target == b.target;
}

int captureBytes(const ReadableObject& source, const InstallationDeclarations::PayloadDigest& expected,
    ReadableObject& output) {
    return SealedPayload::capture(source, expected.size, expected.digest,
        InstallationDeclarations::maxPayloadBytes, output);
}
