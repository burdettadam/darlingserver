#ifndef _DARLINGSERVER_GUEST_METADATA_HPP_
#define _DARLINGSERVER_GUEST_METADATA_HPP_

#include <darlingserver/filesystem-object.hpp>
#include <darlingserver/startup-directories.hpp>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace DarlingServer::Filesystem {

// Intended guest values supplied explicitly by installation. Native owner and
// mode bits are deliberately not used to fill missing declaration fields.
struct GuestMetadataDeclaration {
	enum class Kind { File, Directory, Symlink };
	std::string path;
	std::string component;
	Kind kind = Kind::File;
	uint32_t uid = 0;
	uint32_t gid = 0;
	uint16_t mode = 0;
	std::string target;
};

// A declaration bound to one held lower object. This is NOT an admitted guest
// owner, an access grant, a merged-prefix origin, or a persistent identity.
// Native bytes/modes may still change. Replacement of its name does not replace
// this reference. Consumers must not turn this input into set-ID authority.
class DeclaredObject {
private:
	Object _object;
	GuestMetadataDeclaration _declaration;
	friend class InstallationDeclarations;

public:
	DeclaredObject() = default;
	DeclaredObject(DeclaredObject&&) = default;
	DeclaredObject& operator=(DeclaredObject&&) = default;
	DeclaredObject(const DeclaredObject&) = delete;
	DeclaredObject& operator=(const DeclaredObject&) = delete;
	const Object& object() const noexcept;
	const GuestMetadataDeclaration& declaration() const noexcept;
	int matches(int borrowedFd, bool& output) const;
};

// A bounded, immutable, process-local snapshot of partial declaration catalogs.
// Loading verifies syntax and consistency; binding verifies a literal physical
// lower name, object type and (for links) literal target. Authentication,
// installation freshness/generation, aliases with conflicting declarations,
// upper origin/migration and coherent operation authorization remain separate.
class InstallationDeclarations {
public:
	enum class State { Empty, StartupUnavailable, Unavailable, Loaded };
	static constexpr size_t maxEntries = 4096;
	static constexpr size_t maxCatalogs = 128;
	static constexpr size_t maxBytes = 64u * 1024u * 1024u;

private:
	struct Contents;
	std::unique_ptr<const Contents> _contents;
	State _state = State::Empty;
	int _nativeError = 0;

public:
	InstallationDeclarations();
	~InstallationDeclarations();
	InstallationDeclarations(InstallationDeclarations&&) noexcept;
	InstallationDeclarations& operator=(InstallationDeclarations&&) noexcept;
	InstallationDeclarations(const InstallationDeclarations&) = delete;
	InstallationDeclarations& operator=(const InstallationDeclarations&) = delete;

	// Strict format-1 parser. Exactly the producer's schema and printable ASCII
	// strings are accepted. Unknown/duplicate fields and paths are errors. The
	// output is replaced only on complete success; errors are negative errno.
	static int parse(std::string_view bytes, std::string& component,
		std::vector<GuestMetadataDeclaration>& output);

	// Production entry: only a captured startup lower is eligible. The catalog
	// directory is the compiled ordinary-install path, never a guest/RPC path.
	// No symlink is followed when opening it. Failure is retained explicitly and
	// does not change ordinary startup or create a fallback metadata authority.
	static InstallationDeclarations load(const StartupDirectories& startup,
		const char* catalogDirectory);

	// Internal descriptor entry used by load and native component controls.
	// Inputs stay borrowed. Each component file must be a regular non-symlink
	// named <component>.json on the catalog directory's mount. Entire snapshots
	// publish together; one malformed/unreadable/conflicting catalog rejects all.
	static int loadAt(int borrowedLower, int borrowedCatalogDirectory,
		InstallationDeclarations& output);

	State state() const noexcept;
	int nativeError() const noexcept;
	size_t size() const noexcept;
	size_t catalogCount() const noexcept;

	// Re-resolve a declared physical name below the retained lower with no
	// intermediate symlinks or mount crossings; do not follow the final link.
	// This deliberately does not implement guest vchroot path semantics.
	// Unknown names and unavailable snapshots fail; output survives all errors.
	int bind(const std::string& physicalPath, DeclaredObject& output) const;
};

}
#endif
