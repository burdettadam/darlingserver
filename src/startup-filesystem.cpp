#include <darlingserver/startup-filesystem.hpp>
#include <darlingserver/startup-composefs-coordinator.hpp>
#include <cerrno>
#include <fcntl.h>
#include <darlingserver/process-lifetime.hpp>
#include <system_error>
#include <utility>

using namespace DarlingServer;

// Opaque process-local provenance. Only a completed selected startup owner
// creates it; retained copies identify that same owner without a raw address.
class DarlingServer::StartupFilesystemIdentity {};

StartupFilesystem::StartupFilesystem(Filesystem::StartupDirectories directories,
	StartupProtectedGeneration&& protectedGeneration,
	StartupComposefsGeneration&& composefsGeneration,
	const char* legacyCatalogDirectory, const StartupComposefsChild* startupChild):
	_directories(std::move(directories)) {
	if (protectedGeneration && composefsGeneration)
		throw std::system_error(EINVAL, std::generic_category(), "Conflicting startup filesystem inputs");

	const Filesystem::ProtectedGeneration* captured = nullptr;
	int error = protectedGeneration.get(captured);
	if (error) throw std::system_error(-error, std::generic_category(),
		"Protected generation confinement changed before server startup");

	if (composefsGeneration) {
		if (!startupChild || startupChild->_process <= 0 || startupChild->_pidfd < 0)
			throw std::system_error(EINVAL, std::generic_category(), "Selected startup lacks its waiting child");
		// Duplicate the guard's exact existing handle before it releases the
		// child. Reopening by numeric PID would lose the original lifetime.
		int descriptor = fcntl(startupChild->_pidfd, F_DUPFD_CLOEXEC, 3);
		if (descriptor < 0) throw std::system_error(errno, std::generic_category(),
			"Cannot retain selected startup child identity");
		_initialProcessFD = FD(descriptor);
		_initialProcess = startupChild->_process;
		_initialPipes = startupChild->_pipeStreams;
		_initialNullDevice = startupChild->_nullDevice;
		_initialImageMemory = startupChild->_imageMemoryCapture;
		_replacementImageMemory = startupChild->_replacementImageMemoryCapture;
		error = processLifetimeStatus(_initialProcessFD.fd());
		if (error) throw std::system_error(-error, std::generic_category(), "Selected startup child already exited");
		// Reuse the consuming typed join. It validates the selected generation
		// and confinement, retains the one root capability and supplies the
		// same immutable object/permission core used by path operations.
		error = std::move(composefsGeneration).consumeForInvestigation(_composefsAuthority);
		if (!error) error = Filesystem::PathContext::create(_composefsAuthority, _composefsContext);
		if (error) throw std::system_error(-error, std::generic_category(),
			"Cannot bind selected filesystem before server startup");
		_identity = std::make_shared<const StartupFilesystemIdentity>();
		_source = Source::Composefs;
	} else {
		if (startupChild && *startupChild)
			throw std::system_error(EINVAL, std::generic_category(), "Legacy startup cannot consume a selected child");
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
	_identity(std::move(other._identity)),
	_initialProcess(std::exchange(other._initialProcess, -1)),
	_initialProcessFD(std::move(other._initialProcessFD)),
	_initialPipes(std::move(other._initialPipes)),
	_initialNullDevice(std::move(other._initialNullDevice)),
	_initialImageMemory(std::move(other._initialImageMemory)),
	_replacementImageMemory(std::move(other._replacementImageMemory)) {}

StartupFilesystem& StartupFilesystem::operator=(StartupFilesystem&& other) noexcept {
	if (this != &other) {
		_source = std::exchange(other._source, Source::Empty);
		_protectedGeneration = std::move(other._protectedGeneration);
		_directories = std::move(other._directories);
		_legacyDeclarations = std::move(other._legacyDeclarations);
		_composefsAuthority = std::move(other._composefsAuthority);
		_composefsContext = std::move(other._composefsContext);
		_identity = std::move(other._identity);
		_initialProcess = std::exchange(other._initialProcess, -1);
		_initialProcessFD = std::move(other._initialProcessFD);
		_initialPipes = std::move(other._initialPipes);
		_initialNullDevice = std::move(other._initialNullDevice);
		_initialImageMemory = std::move(other._initialImageMemory);
		_replacementImageMemory = std::move(other._replacementImageMemory);
	}
	return *this;
}

int StartupFilesystem::legacyOwnerOf(const Filesystem::Object& held, Filesystem::GuestOwner& output) const {
	if (_source != Source::Legacy) return -ENXIO;
	const Filesystem::ProtectedGeneration* generation = nullptr;
	if (int error = protectedGeneration(generation)) return error;
	if (!generation) return -ENODATA;
	// Resolve only the exact pair pinned during assembly. Even the lower
	// must independently match the authenticated generation's live pin.
	const Filesystem::Object* lower = nullptr;
	int error = _directories.lowerForPrefixRoot(held, lower);
	if (error && error != -ENODATA) return error;
	if (lower) return _protectedGeneration.lowerOwner(*lower, output);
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
	auto authority = _composefsAuthority;
	Filesystem::RecordedStatus root;
	int error = authority.status(_composefsContext.root(), root);
	if (error) return error;
	return root.metadata.kind == Filesystem::Records::Kind::Directory ? 0 : -ESTALE;
}

int StartupFilesystem::selectForProcess(Filesystem::PathContext& output) const {
	if (_source != Source::Composefs) return -ENOENT;
	int error = status();
	if (error) return error;
	output = _composefsContext;
	return 0;
}

int StartupFilesystem::initialProcessStatus(pid_t nativeProcess) const {
	if (_source != Source::Composefs || !_identity) return -ENOENT;
	if (nativeProcess <= 0 || nativeProcess != _initialProcess) return -EPERM;
	return processLifetimeStatus(_initialProcessFD.fd());
}
