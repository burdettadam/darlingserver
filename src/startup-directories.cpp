#include <darlingserver/startup-directories.hpp>

#include <cerrno>
#include <fcntl.h>
#include <new>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <utility>

namespace DarlingServer::Filesystem {

int OverlaySource::observe(int borrowed, OverlaySource& output) {
	OverlaySource candidate;
	int error = Object::pin(borrowed, candidate.directory);
	if (error) return error;
	struct statvfs mount{};
	if (fstatvfs(candidate.directory.descriptor(), &mount) < 0) {
		// Only missing mount IDs from pin() allow legacy startup.
		return errno == ENOSYS || errno == ENOTSUP ? -EIO : -errno;
	}
	candidate.readOnly = (mount.f_flag & ST_RDONLY) != 0;
	output = std::move(candidate);
	return 0;
}

int OverlaySource::check(int opened) const {
	OverlaySource current;
	NativeMetadata before{}, now{};
	int error = OverlaySource::observe(opened, current);
	if (!error) error = directory.metadata(before);
	if (!error) error = current.directory.metadata(now);
	if (error) return error;
	// A remount can change ST_RDONLY without changing any identity field.
	return sameNativeIdentity(before, now) && readOnly == current.readOnly ? 0 : -ESTALE;
}

struct StartupDirectories::References {
	Object installedLower;
	Object assembledPrefix;
	NativeMetadata upperIdentity{};
	int upperError = -ENODATA;
};

namespace {

int pinDirectory(int borrowed, Object& output) {
	if (borrowed < 0) return -EBADF;
	// Reopen only "." relative to the held directory, not its diagnostic path.
	// O_PATH avoids retaining a read-open granted during privileged setup.
	int opened = openat(borrowed, ".", O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (opened < 0) return -errno;
	FD path(opened);
	return Object::pin(path.fd(), output);
}

}

StartupDirectories::StartupDirectories() = default;
StartupDirectories::~StartupDirectories() = default;

StartupDirectories::StartupDirectories(StartupDirectories&& other) noexcept:
	_state(other._state), _nativeError(other._nativeError),
	_references(std::move(other._references)) {
	other._state = State::Empty;
	other._nativeError = 0;
}

StartupDirectories& StartupDirectories::operator=(StartupDirectories&& other) noexcept {
	if (this != &other) {
		_references = std::move(other._references);
		_state = other._state;
		_nativeError = other._nativeError;
		other._state = State::Empty;
		other._nativeError = 0;
	}
	return *this;
}

StartupDirectories StartupDirectories::unregistered(RunMode::Mode mode) noexcept {
	StartupDirectories result;
	switch (mode) {
		case RunMode::Mode::Root: result._state = State::BackendUnavailable; break;
		case RunMode::Mode::Rootless: result._state = State::RootlessUnavailable; break;
		case RunMode::Mode::NonRoot: result._state = State::NonRootUnavailable; break;
		default:
			result._state = State::CaptureUnavailable;
			result._nativeError = -EINVAL;
			break;
	}
	return result;
}

StartupDirectories StartupDirectories::bindingUnavailable(int nativeError) noexcept {
	StartupDirectories result;
	result._state = State::BindingUnavailable;
	result._nativeError = nativeError < 0 ? nativeError : -EINVAL;
	return result;
}

StartupDirectories StartupDirectories::captureRootKernelOverlay(int borrowedLower, int borrowedPrefix,
	std::optional<int> borrowedUpper) {
	StartupDirectories result;
	result._state = State::CaptureUnavailable;
	try {
		auto candidate = std::make_unique<References>();
		int error = pinDirectory(borrowedLower, candidate->installedLower);
		if (error == 0) error = pinDirectory(borrowedPrefix, candidate->assembledPrefix);
		if (error < 0) {
			result._nativeError = error;
			return result;
		}
		if (borrowedUpper) {
			Object upper;
			NativeMetadata lower{}, assembled{}, observed{};
			int upperError = pinDirectory(*borrowedUpper, upper);
			if (!upperError) upperError = upper.metadata(observed);
			if (!upperError) upperError = candidate->installedLower.metadata(lower);
			if (!upperError) upperError = candidate->assembledPrefix.metadata(assembled);
			if (!upperError) {
				if (!observed.links || !assembled.links || sameNativeIdentity(lower, observed))
					upperError = -ESTALE;
				else if (observed.mountId == assembled.mountId)
					upperError = -EXDEV;
				else
					candidate->upperIdentity = observed;
			}
			candidate->upperError = upperError;
		}
		result._references = std::move(candidate);
		result._state = State::Captured;
	} catch (const std::bad_alloc&) {
		result._nativeError = -ENOMEM;
	}
	return result;
}

StartupDirectories::State StartupDirectories::state() const noexcept { return _state; }
int StartupDirectories::nativeError() const noexcept { return _nativeError; }
bool StartupDirectories::available() const noexcept { return _references != nullptr; }
const Object* StartupDirectories::installedLower() const noexcept {
	return _references ? &_references->installedLower : nullptr;
}
const Object* StartupDirectories::assembledPrefix() const noexcept {
	return _references ? &_references->assembledPrefix : nullptr;
}

int StartupDirectories::lowerForPrefixRoot(const Object& held, const Object*& lower) const {
	if (!_references) return -ENXIO;
	NativeMetadata root{}, observed{};
	if (int error = _references->assembledPrefix.metadata(root)) return error;
	if (int error = held.metadata(observed)) return error;
	if (!S_ISDIR(observed.mode) || !sameNativeIdentity(root, observed)) return -ENODATA;
	lower = &_references->installedLower;
	return 0;
}

int StartupDirectories::checkWritableUpperRoot(const Object& assembled, const Object& upper) const {
	if (!_references) return -ENXIO;
	if (_references->upperError) return _references->upperError;
	NativeMetadata retained{}, actualAssembled{}, actualUpper{};
	if (int error = _references->assembledPrefix.metadata(retained)) return error;
	if (int error = assembled.metadata(actualAssembled)) return error;
	if (int error = upper.metadata(actualUpper)) return error;
	if (!S_ISDIR(actualAssembled.mode) || !S_ISDIR(actualUpper.mode) ||
		!actualAssembled.links || !actualUpper.links ||
		!sameNativeIdentity(retained, actualAssembled) ||
		!sameNativeIdentity(_references->upperIdentity, actualUpper)) return -ESTALE;
	return 0;
}

void StartupDirectories::reset() noexcept {
	_references.reset();
	_state = State::Empty;
	_nativeError = 0;
}

}
