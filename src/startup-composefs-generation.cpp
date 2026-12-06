#include <darlingserver/startup-composefs-generation.hpp>
#include <darlingserver/filesystem-authority.hpp>
#include <cerrno>
#include <new>
#include <system_error>
#include <sysexits.h>
#include <unistd.h>
#include <utility>

using namespace DarlingServer;

int StartupComposefsGeneration::captureAndDrop(const char* absoluteGenerationPath,
	const char* absoluteImagePath, const char* absoluteMountedRootPath,
	const Filesystem::ComposefsGenerationSelection& selection, StartupComposefsGeneration& output) {
	if (output) return -EBUSY;
	// Allocate the independent selection before the native transaction. After
	// it starts, a failed handoff cannot return to a legacy startup branch.
	StartupComposefsGeneration candidate;
	try { candidate._selection = selection; }
	catch (const std::bad_alloc&) { return -ENOMEM; }
	const int error = Filesystem::ComposefsGeneration::captureAndDrop(absoluteGenerationPath,
		absoluteImagePath, absoluteMountedRootPath, candidate._selection, candidate._generation);
	if (error) return error;
	try {
		const Filesystem::ComposefsGeneration* captured = nullptr;
		if (!candidate.get(captured) && captured) {
			output = std::move(candidate);
			return 0;
		}
	} catch (...) {}
	candidate._generation = Filesystem::ComposefsGeneration();
	_exit(EX_OSERR);
}

int StartupComposefsGeneration::get(const Filesystem::ComposefsGeneration*& output) const {
	output = nullptr;
	if (!_generation) return 0;
	const int error = _generation.confinementStatus();
	if (error) return error;
	if (_generation.identifier() != _selection.generation.identifier ||
		_generation.manifestDigest() != _selection.generation.manifestDigest ||
		_generation.imageVerityDigest() != _selection.imageVerityDigest) return -ESTALE;
	output = &_generation;
	return 0;
}

StartupComposefsGeneration StartupComposefsGeneration::checkedForServer(StartupComposefsGeneration&& prepared) {
	const Filesystem::ComposefsGeneration* captured = nullptr;
	const int error = prepared.get(captured);
	if (error) throw std::system_error(-error, std::generic_category(),
		"Composefs generation confinement changed before server startup");
	return std::move(prepared);
}

int StartupComposefsGeneration::consumeForInvestigation(Filesystem::FilesystemAuthority& output) && {
	const Filesystem::ComposefsGeneration* captured = nullptr;
	const int error = get(captured);
	if (error) return error;
	if (!captured) return -ENOENT;
	const int joined = Filesystem::FilesystemAuthority::constructComposefsInvestigation(
		std::move(_generation), output, _reporting);
	if (!joined) _reporting.reset();
	return joined;
}
