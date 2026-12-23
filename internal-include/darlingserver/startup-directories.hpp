#ifndef _DARLINGSERVER_STARTUP_DIRECTORIES_HPP_
#define _DARLINGSERVER_STARTUP_DIRECTORIES_HPP_

#include <darlingserver/filesystem-object.hpp>
#include <darlingserver/run-mode.hpp>
#include <memory>
#include <optional>

namespace DarlingServer::Filesystem {

// One startup attempt only. A stable read-only view is a prerequisite for
// preserving lower metadata, not proof that no other view can write it.
struct OverlaySource {
	Object directory;
	bool readOnly = false;

	static int observe(int borrowed, OverlaySource& output);
	int check(int opened) const;
};

// Startup's directory references, not an installation/ownership authority.
// Only main's successful Root/kernel-overlay path supplies a captured pair.
// Neither member classifies arbitrary objects or records mirrored origins.
class StartupDirectories {
public:
	enum class State {
		Empty,
		RootlessUnavailable,
		NonRootUnavailable,
		BackendUnavailable,
		BindingUnavailable,
		CaptureUnavailable,
		Captured,
	};

private:
	struct References;
	State _state = State::Empty;
	int _nativeError = 0;
	std::unique_ptr<const References> _references;

public:
	StartupDirectories();
	~StartupDirectories();
	StartupDirectories(StartupDirectories&& other) noexcept;
	StartupDirectories& operator=(StartupDirectories&& other) noexcept;
	StartupDirectories(const StartupDirectories&) = delete;
	StartupDirectories& operator=(const StartupDirectories&) = delete;

	static StartupDirectories unregistered(RunMode::Mode mode) noexcept;
	static StartupDirectories bindingUnavailable(int nativeError) noexcept;

	// Called only after startup used borrowedLower as the kernel mount's actual
	// lowerdir and obtained borrowedPrefix from the successful assembly. Inputs
	// remain the caller's; keep them open throughout this call. Both retained
	// references are O_PATH | O_CLOEXEC. Failure preserves its negative native
	// error and retains neither half; ordinary startup need not fail with it.
	// A supplied upper is the descriptor passed to this same kernel mount.
	// Only its identity is recorded. An unavailable upper leaves the pair usable.
	static StartupDirectories captureRootKernelOverlay(int borrowedLower, int borrowedPrefix,
		std::optional<int> borrowedUpper = std::nullopt);

	State state() const noexcept;
	int nativeError() const noexcept;
	bool available() const noexcept;
	const Object* installedLower() const noexcept;
	const Object* assembledPrefix() const noexcept;
	// The assembly transaction establishes exactly one cross-mount pair.
	// Descendants, including copied files, do not inherit this correspondence.
	int lowerForPrefixRoot(const Object& held, const Object*& lower) const;
	// Confirm the two exact roots of this startup attempt. This does not
	// classify descendants or provide an upper descriptor or ownership authority.
	int checkWritableUpperRoot(const Object& assembled, const Object& upper) const;
	void reset() noexcept;
};

}
#endif
