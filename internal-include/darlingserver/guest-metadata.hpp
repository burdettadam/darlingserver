#ifndef _DARLINGSERVER_GUEST_METADATA_HPP_
#define _DARLINGSERVER_GUEST_METADATA_HPP_

#include <darlingserver/filesystem-object.hpp>
#include <darlingserver/readable-object.hpp>
#include <darlingserver/startup-directories.hpp>
#include <array>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace DarlingServer::Filesystem {

using DeclarationGeneration = std::array<uint8_t, 32>;

// Internal process-local instance identity. Only a successfully captured eager
// snapshot can create one. Retaining this opaque token prevents identity reuse;
// it is neither a serialized handle nor proof of authentication/authorization.
class InstallationSnapshotIdentity;
using InstallationSnapshot = std::shared_ptr<const InstallationSnapshotIdentity>;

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
	DeclarationGeneration _generation{};
	InstallationSnapshot _snapshot;
	bool _hasGeneration = false;
	bool _protectedInput = false;
	friend class InstallationDeclarations;

public:
	DeclaredObject() = default;
	DeclaredObject(DeclaredObject&&) = default;
	DeclaredObject& operator=(DeclaredObject&&) = default;
	DeclaredObject(const DeclaredObject&) = delete;
	DeclaredObject& operator=(const DeclaredObject&) = delete;
	const Object& object() const noexcept;
	const GuestMetadataDeclaration& declaration() const noexcept;
	// Declaration-content digest only, not immutable native payload identity.
	const DeclarationGeneration* generation() const noexcept;
	// Retained eager snapshot instance, or empty for a lazy Loaded binding.
	// The binding and its token may outlive the snapshot that produced them.
	InstallationSnapshot snapshot() const noexcept;
	// Historical input checks at capture, never a current permission grant.
	bool protectedInput() const noexcept;
	int matches(int borrowedFd, bool& output) const;
};

// Immutable copied regular-file bytes, verified against an installer payload
// record after native sealing. The retained source identifies the original
// declared object; it does not claim that object's bytes remain unchanged.
// This supplies no access-route, execution, guest-owner or set-ID authority.
class CapturedPayload {
private:
	ReadableObject _bytes;
	DeclaredObject _source;
	DeclarationGeneration _payloadGeneration{};
	DeclarationGeneration _contentDigest{};
	uint64_t _size = 0;
	friend class InstallationDeclarations;

public:
	CapturedPayload() = default;
	CapturedPayload(CapturedPayload&&) = default;
	CapturedPayload& operator=(CapturedPayload&&) = default;
	CapturedPayload(const CapturedPayload&) = delete;
	CapturedPayload& operator=(const CapturedPayload&) = delete;
	const ReadableObject& bytes() const noexcept;
	const DeclaredObject& source() const noexcept;
	const DeclarationGeneration* payloadGeneration() const noexcept;
	const DeclarationGeneration* contentDigest() const noexcept;
	uint64_t size() const noexcept;
};

// A bounded, immutable, process-local snapshot of partial declaration catalogs.
// The untrusted reader verifies syntax and consistency. Snapshot loading also
// verifies one exact digest manifest and retains every declared object. The
// production path additionally authenticates host-root control of held inputs.
// No state grants guest ownership/access, authenticates native payload bytes,
// or supplies persistent prefix origin and coherent operation authorization.
class InstallationDeclarations {
public:
	enum class State { Empty, StartupUnavailable, Unavailable, Loaded, Snapshot, ProtectedSnapshot };
	static constexpr size_t maxEntries = 16384;
	static constexpr size_t maxCatalogs = 128;
	static constexpr size_t maxBytes = 64u * 1024u * 1024u;
	static constexpr size_t maxManifestBytes = 32u * 1024u;
	static constexpr size_t maxPayloadManifestBytes = 64u * 1024u * 1024u;
	static constexpr uint64_t maxPayloadBytes = 1024ull * 1024ull * 1024ull;
	struct CatalogDigest {
		std::string filename;
		DeclarationGeneration digest;
	};
	struct PayloadDigest {
		std::string path;
		uint64_t size = 0;
		DeclarationGeneration digest{};
	};

private:
	struct Contents;
	std::unique_ptr<const Contents> _contents;
	State _state = State::Empty;
	int _nativeError = 0;
	static int loadImpl(int borrowedLower, int borrowedCatalogDirectory,
		bool snapshot, bool protect, InstallationDeclarations& output);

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
	static int parseManifest(std::string_view bytes, std::vector<CatalogDigest>& output);
	static int parsePayloadManifest(std::string_view bytes, DeclarationGeneration& declarations,
		std::vector<PayloadDigest>& output);

	// Production entry: only a captured startup lower is eligible. The catalog
	// directory is the compiled ordinary-install path, never a guest/RPC path.
	// Requires a complete identity-mapped native UID/GID namespace, an ordinary
	// process, root-protected inputs and the manifest. Failure stays explicit;
	// it neither changes ordinary startup nor falls back to untrusted authority.
	static InstallationDeclarations load(const StartupDirectories& startup,
		const char* catalogDirectory);

	// Internal descriptor entry used by load and native component controls.
	// Inputs stay borrowed. Each component file must be a regular non-symlink
	// named <component>.json on the catalog directory's mount. The reserved name
	// generation.manifest and payloads.manifest are ignored WITHOUT validating
	// them. Entire declarations
	// publish together; one malformed/unreadable/conflicting catalog rejects all.
	static int loadAt(int borrowedLower, int borrowedCatalogDirectory,
		InstallationDeclarations& output);

	// Untrusted descriptor snapshot entry: requires the exact manifest/catalog
	// set, eagerly pins all declared objects, and rejects conflicting held alias
	// metadata. Returns Snapshot, never ProtectedSnapshot. Retains up to 16384
	// object descriptors; EMFILE/ENFILE reject the entire candidate, no fallback.
	static int snapshotAt(int borrowedLower, int borrowedCatalogDirectory,
		InstallationDeclarations& output);

	State state() const noexcept;
	int nativeError() const noexcept;
	size_t size() const noexcept;
	size_t catalogCount() const noexcept;
	const DeclarationGeneration* generation() const noexcept;
	// Exact payloads.manifest digest, if present and bound to the complete
	// declared regular-file set. No payload bytes are validated by loading it.
	const DeclarationGeneration* payloadGeneration() const noexcept;
	// Only Snapshot/ProtectedSnapshot have an identity. Retaining it does not
	// retain the entire declaration set or its native descriptors.
	InstallationSnapshot snapshot() const noexcept;

	// Match the pinned borrowed object against this eager snapshot's retained
	// members; no pathname, byte comparison or owner projection supplies origin.
	// A hard-link alias to the same held native object matches. A different
	// mount (including the merged overlay) or an unmatched upper/native object
	// does not. The returned declaration is a canonical registered record, not
	// a claim about the caller's lookup path or access route.
	//
	// Requires an exact retained snapshot instance, not its declaration digest.
	// Loaded/unavailable: ENODATA; null identity: EINVAL; other identity: ESTALE;
	// unmatched object: ENOENT. Native pin/stat errors propagate. All errors
	// preserve output. Success duplicates the stored O_PATH member, not any
	// read/write privileges of borrowedFd, and does not authorize an operation.
	// The caller keeps borrowedFd open until it has been duplicated.
	int lookup(int borrowedFd, const InstallationSnapshot& expectedSnapshot,
		DeclaredObject& output) const;

	// Copy one exact retained member from a caller-supplied read-only regular
	// descriptor, then seal and hash the copy against its installer record.
	// Never reopen the original O_PATH member or upgrade native access. A new
	// O_RDONLY view is opened only for our owned sealed memfd and identity-checked.
	// Missing payload manifest: ENODATA; non-readable input: EINVAL; size/content
	// disagreement: ESTALE; capture over maxPayloadBytes: EFBIG. lookup's token
	// and membership errors and native failures remain errors. No unsealed
	// fallback. Failure preserves output; success survives snapshot destruction.
	int capturePayload(int borrowedReadFd, const InstallationSnapshot& expectedSnapshot,
		CapturedPayload& output) const;

	// Loaded re-resolves a declared physical name below the retained lower.
	// Snapshot/ProtectedSnapshot duplicate the eagerly held member instead;
	// later pathname replacement cannot attach its old declaration to a new
	// object. Neither form implements guest vchroot path semantics.
	// Unknown names and unavailable snapshots fail; output survives all errors.
	int bind(const std::string& physicalPath, DeclaredObject& output) const;
};

}
#endif
