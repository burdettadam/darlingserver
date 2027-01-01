#include <darlingserver/startup-filesystem.hpp>
#include <darlingserver/startup-composefs-coordinator.hpp>
#include <cerrno>
#include <fcntl.h>
#include <darlingserver/process-lifetime.hpp>
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/supervisor-channel.hpp>
#include <system_error>
#include <utility>

using namespace DarlingServer;

// Opaque process-local provenance. Only a completed selected startup owner
// creates it; retained copies identify that same owner without a raw address.


int StartupComposefsChild::legacyHandoffStatus(const Filesystem::ProtectedGeneration* image) const noexcept {
	if (!image || _pipeStreams) return -EINVAL;
	if (_legacyEnrollment && image->manifestDigest() != *_legacyEnrollment) return -ESTALE;
	// Only the pinned enrollment path may supply this complete set.
	const bool enrolled = _legacyEnrollment.has_value();
	return bool(_nullDevice) == enrolled && bool(_imageMemoryCapture) == enrolled &&
		bool(_replacementImageMemoryCapture) == enrolled ? 0 : -EINVAL;
}

StartupFilesystem::StartupFilesystem(Filesystem::StartupDirectories directories,
	StartupProtectedGeneration&& protectedGeneration,
	StartupComposefsGeneration&& composefsGeneration,
	const char* legacyCatalogDirectory, const StartupComposefsChild* startupChild,
	const Filesystem::PathContext::Installation* mount):
	_directories(std::move(directories)) {
	if ((protectedGeneration && composefsGeneration) || (mount && !composefsGeneration))
		throw std::system_error(EINVAL, std::generic_category(), "Conflicting startup filesystem inputs");

	const Filesystem::ProtectedGeneration* captured = nullptr;
	int error = protectedGeneration.get(captured);
	if (error) throw std::system_error(-error, std::generic_category(),
		"Protected generation confinement changed before server startup");

	// Both protected inputs originate with a waiting child. A standalone
	// generation reader has no child and can never release a guest.
	if (composefsGeneration || startupChild) {
		if (!startupChild || startupChild->_process <= 0 || startupChild->_pidfd < 0)
			throw std::system_error(EINVAL, std::generic_category(), "Selected startup lacks its waiting child");
		if (!composefsGeneration || startupChild->_legacyEnrollment) {
			if (int status = startupChild->legacyHandoffStatus(captured))
				throw std::system_error(-status, std::generic_category(), "Invalid legacy startup handoff");
		}
		// Duplicate the guard's exact existing handle before it releases the
		// child. Reopening by numeric PID would lose the original lifetime.
		int descriptor = fcntl(startupChild->_pidfd, F_DUPFD_CLOEXEC, 3);
		if (descriptor < 0) throw std::system_error(errno, std::generic_category(),
			"Cannot retain selected startup child identity");
		_initialProcessFD = FD(descriptor);
		_initialProcess = startupChild->_process;
		error = processLifetimeStatus(_initialProcessFD.fd());
		if (error) throw std::system_error(-error, std::generic_category(), "Protected startup child already exited");
	}
	if (composefsGeneration || (startupChild && startupChild->_legacyEnrollment)) {
		_initialResources = std::make_shared<const InitialResources>(InitialResources{
			startupChild->_terminalPin, startupChild->_pipeStreams, startupChild->_nullDevice,
			startupChild->_imageMemoryCapture, startupChild->_replacementImageMemoryCapture});
	}
	if (composefsGeneration) {
		// Reuse the consuming typed join. It validates the selected generation
		// and confinement, retains the one root capability and supplies the
		// same immutable object/permission core used by path operations.
		error = std::move(composefsGeneration).consumeForInvestigation(_composefsAuthority);
		Filesystem::PathContext context;
		if (!error) error = mount ?
			Filesystem::PathContext::createInstalled(_composefsAuthority, *mount, context) :
			Filesystem::PathContext::create(_composefsAuthority, context);
		if (error) throw std::system_error(-error, std::generic_category(),
			"Cannot bind selected filesystem before server startup");
		_composefsContext = std::make_shared<const Filesystem::PathContext>(std::move(context));
		if (mount) _writable = mount->data;
		_identity = std::shared_ptr<const StartupFilesystemIdentity>(new StartupFilesystemIdentity(startupChild->_terminalPin));
		_source = Source::Composefs;
	} else {
		_protectedGeneration = std::move(protectedGeneration);
		_legacyDeclarations = Filesystem::InstallationDeclarations::load(_directories, legacyCatalogDirectory);
		_source = Source::Legacy;
	}
}

StartupFilesystem::StartupFilesystem(StartupFilesystem&& other) noexcept:
	_source(std::exchange(other._source, Source::Empty)),
	_protectedGeneration(std::move(other._protectedGeneration)),
	_directories(std::move(other._directories)),
	_legacyDeclarations(std::move(other._legacyDeclarations)),
	_composefsAuthority(std::move(other._composefsAuthority)),
	_composefsContext(std::move(other._composefsContext)),
	_writable(std::move(other._writable)),
	_identity(std::move(other._identity)),
	_initialProcess(std::exchange(other._initialProcess, -1)),
	_initialProcessFD(std::move(other._initialProcessFD)),
	_initialResources(std::move(other._initialResources)) {}

StartupFilesystem& StartupFilesystem::operator=(StartupFilesystem&& other) noexcept {
	if (this != &other) {
		_source = std::exchange(other._source, Source::Empty);
		_protectedGeneration = std::move(other._protectedGeneration);
		_directories = std::move(other._directories);
		_legacyDeclarations = std::move(other._legacyDeclarations);
		_composefsAuthority = std::move(other._composefsAuthority);
		_composefsContext = std::move(other._composefsContext);
		_writable = std::move(other._writable);
		_identity = std::move(other._identity);
		_initialProcess = std::exchange(other._initialProcess, -1);
		_initialProcessFD = std::move(other._initialProcessFD);
		_initialResources = std::move(other._initialResources);
	}
	return *this;
}

int StartupFilesystem::legacyOwnerOf(const Filesystem::Object& held, std::optional<Filesystem::GuestOwner>& output) const {
	if (_source != Source::Legacy) return -ENXIO;
	const Filesystem::ProtectedGeneration* generation = nullptr;
	if (int error = protectedGeneration(generation)) return error;
	if (!generation) return -ENODATA;
	// Resolve only the exact pair pinned during assembly. Even the lower
	// must independently match the authenticated generation's live pin.
	const Filesystem::Object* lower = nullptr;
	int error = _directories.lowerForPrefixRoot(held, lower);
	if (error && error != -ENODATA) return error;
	if (lower) {
		Filesystem::GuestOwner owner{};
		if (int error = _protectedGeneration.lowerOwner(*lower, owner)) return error;
		output = owner;
		return 0;
	}
	return _protectedGeneration.overlayOwner(held, output);
}

int StartupFilesystem::protectedGeneration(const Filesystem::ProtectedGeneration*& output) const {
	return _protectedGeneration.get(output);
}

int StartupFilesystem::status() const {
	if (_source == Source::Empty) return -ENOENT;
	if (_source == Source::Legacy) {
		const Filesystem::ProtectedGeneration* captured = nullptr;
		return _protectedGeneration.get(captured);
	}
	auto context = std::atomic_load(&_composefsContext);
	return context ? context->startupStatus() : -ESHUTDOWN;
}

int StartupFilesystem::selectForProcess(Filesystem::PathContext& output) const {
	if (_source != Source::Composefs) return -ENOENT;
	auto context = std::atomic_load(&_composefsContext);
	if (!context) return -ESHUTDOWN;
	if (int error = context->startupStatus()) return error;
	output = *context;
	return 0;
}

// Only the designated server reaper calls this after successful init exit.
// Stop new context acquisition before releasing our mount reference. Existing
// copies and open handles keep the authority busy and prevent a clean commit.
int StartupFilesystem::closeWritable() {
	if (!_writable || _source != Source::Composefs) return -ENOENT;
	if (std::atomic_load(&_initialResources)) return -EBUSY;
	if (processLifetimeStatus(_initialProcessFD.fd(), MissingLifetime::InvalidDescriptor) != -ESRCH)
		return -EBUSY;
	std::atomic_store(&_composefsContext, std::shared_ptr<const Filesystem::PathContext>{});
	if (int error = _writable->close()) return error;
	return _writable->closeStatus() == Filesystem::CloseStatus::Confirmed ? 0 : -EIO;
}

int StartupFilesystem::initialProcessStatus(pid_t nativeProcess) const {
	if (_source != Source::Composefs || !_identity) return -ENOENT;
	if (nativeProcess <= 0 || nativeProcess != _initialProcess) return -EPERM;
	return processLifetimeStatus(_initialProcessFD.fd());
}

int StartupComposefsChild::legacyChannelStatus(pid_t process, InitialImageMemoryCapture& initial,
	ReplacementImageMemoryCapture& replacement) {
	if (initial._nativeProcess != process || replacement._nativeProcess != process) return -ESTALE;
	// Check-in runs on a server worker. Never wait behind an exchange or
	// change channel options while observing the enrolled pair.
	std::unique_lock first(initial._mutex, std::try_to_lock);
	if (!first.owns_lock()) return -EAGAIN;
	std::unique_lock second(replacement._mutex, std::try_to_lock);
	if (!second.owns_lock()) return -EAGAIN;
	return SupervisorTransport::channelPairStatus(initial._channel.fd(), replacement._channel.fd(),
		initial._supervisor);
}

int StartupFilesystem::legacyCheckinStatus(pid_t nativeProcess, int registrationPin) const {
	if (_source != Source::Legacy) return -ENXIO;
	// The enrollment belongs only to the launcher's direct child. Ordinary
	// descendants follow native check-in and acquire none of these resources.
	if (nativeProcess != _initialProcess) return 0;
	auto resources = std::atomic_load(&_initialResources);
	if (!resources) return 0;
	if (!resources->initial || !resources->replacement || !resources->nullDevice) return -ESTALE;
	if (int error = ExecNativeObservers::matchProcessPins(_initialProcessFD.fd(), registrationPin,
		nativeProcess)) return error;
	if (int error = StartupComposefsChild::legacyChannelStatus(nativeProcess,
		*resources->initial, *resources->replacement)) return error;
	return processLifetimeStatus(_initialProcessFD.fd());
}

// The guard still owns reaping. Its original pidfd and the retained duplicate
// must name a live child before the one-shot readiness byte can be sent.
int StartupFilesystem::releaseChild(StartupComposefsChild& child, bool requireImage) const {
	if (!child || _initialProcess <= 0 || child._process != _initialProcess) return -ESTALE;
	int error = processLifetimeStatus(_initialProcessFD.fd());
	auto resources = std::atomic_load(&_initialResources);
	if (!error && (resources || _source == Source::Composefs)) {
		// A changed child inventory after Server construction cannot be
		// released against the earlier snapshot. Check before the ready byte.
		if (!resources || resources->terminalPin != child._terminalPin || resources->pipes != child._pipeStreams ||
			resources->nullDevice != child._nullDevice || resources->initial != child._imageMemoryCapture ||
			resources->replacement != child._replacementImageMemoryCapture) error = -ESTALE;
	}
	if (!error && _source == Source::Legacy) {
		// Recheck the original pinned graph after server construction. Never
		// transfer a guest executable right from a projected file's owner.
		const Filesystem::ProtectedGeneration* generation = nullptr;
		error = protectedGeneration(generation);
		if (!error && bool(resources) != bool(child._legacyEnrollment)) error = -ESTALE;
		if (!error) error = child.legacyHandoffStatus(generation);
		if (!error) error = generation->observeRetained();
	} else if (!error) {
		error = status();
	}
	if (error) {
		child.retire();
		return error;
	}
	return child.allowReady(requireImage);
}
