#ifndef _DARLINGSERVER_FILESYSTEM_AUTHORITY_HPP_
#define _DARLINGSERVER_FILESYSTEM_AUTHORITY_HPP_

#include <darlingserver/filesystem-records.hpp>
#include <memory>
#include <optional>

namespace DarlingServer::Filesystem {
struct AuthorityState;
struct AuthorityReference;

// Internal inputs only. A later authenticated adapter must sample Process
// credentials before acquiring the volume lock. No RPC accepts this struct.
struct OperationCredentials {
	uint32_t realUid, effectiveUid, realGid, effectiveGid;
	std::vector<uint32_t> supplementaryGroups;
	uint16_t umask;
};
struct ComponentVolume {
	Records::VolumeId volume;
	Records::GenerationId generation;
	bool readOnly;
};
struct ExplicitSeed {
	std::string path; // Empty is the required root declaration; otherwise exact relative names.
	Records::Metadata metadata;
};
struct RecordedStatus {
	Records::Key key;
	Records::Metadata metadata;
	uint64_t logicalLinks;
	uint64_t nativeSize;
};
enum class ComponentState { ActiveDevelopment, Poisoned, Closed };
enum class CloseStatus { NotAttempted, ReferencesOutstanding, FailedBeforeRename,
	IndeterminateAfterRename, Confirmed };
enum class DataAccess { Read, Write, ReadWrite };

// Copying this internal reference retains the same admitted component record.
// No descriptor is exposed: all data writes stay inside revision accounting.
class RecordedReference {
	std::shared_ptr<AuthorityReference> _reference;
	friend struct AuthorityState;
	friend class FilesystemAuthority;
public:
	RecordedReference() = default;
	void reset() noexcept { _reference.reset(); }
	explicit operator bool() const noexcept { return bool(_reference); }
};

// A complete bounded *component* for a caller-owned subtree. Every constructor
// is explicitly developmental. No startup registration, trusted-generation
// admission, guest path-language resolver, FD adoption or activation exists.
// Component-name operations are serialized; out-of-band native mutations are
// unsupported and detected mismatches withdraw reads as well as mutations.
class FilesystemAuthority {
	std::shared_ptr<AuthorityState> _state;
public:
	FilesystemAuthority() = default;
	static int seedDevelopment(int borrowedRoot, int borrowedPrivateStage, int borrowedStore,
		const ComponentVolume& volume, const std::vector<ExplicitSeed>& seed,
		std::shared_ptr<Records::Faults> faults, FilesystemAuthority& output);
	static int resumeDevelopment(int borrowedRoot, int borrowedPrivateStage, int borrowedStore,
		const ComponentVolume& volume, std::shared_ptr<Records::Faults> faults, FilesystemAuthority& output);
	static int productionActivationStatus() noexcept;
	ComponentState state() const noexcept;
	CloseStatus closeStatus() const noexcept;
	int root(RecordedReference& output);
	int lookup(const RecordedReference& directory, const std::string& name,
		const OperationCredentials& credentials, RecordedReference& output);
	int status(const RecordedReference& object, RecordedStatus& output);
	int readlink(const RecordedReference& object, std::string& output);
	int access(const RecordedReference& directory, const std::string& name,
		const OperationCredentials& credentials, int mask);
	int open(const RecordedReference& directory, const std::string& name,
		const OperationCredentials& credentials, DataAccess access, RecordedReference& output);
	int read(const RecordedReference& object, uint64_t offset, size_t size, std::vector<uint8_t>& output);
	int write(const RecordedReference& object, const OperationCredentials& credentials,
		uint64_t offset, const std::vector<uint8_t>& bytes);
	int truncate(const RecordedReference& object, const OperationCredentials& credentials, uint64_t size);
	int create(const RecordedReference& directory, const std::string& name,
		const OperationCredentials& credentials, Records::Kind kind, uint16_t mode,
		const std::string& symlinkTarget, DataAccess initialAccess, RecordedReference& output);
	int chmod(const RecordedReference& object, const OperationCredentials& credentials, uint16_t mode);
	int chown(const RecordedReference& object, const OperationCredentials& credentials,
		std::optional<uint32_t> uid, std::optional<uint32_t> gid);
	int link(const RecordedReference& sourceDirectory, const std::string& sourceName,
		const RecordedReference& targetDirectory, const std::string& targetName,
		const OperationCredentials& credentials);
	int rename(const RecordedReference& sourceDirectory, const std::string& sourceName,
		const RecordedReference& targetDirectory, const std::string& targetName,
		const OperationCredentials& credentials);
	int remove(const RecordedReference& directory, const std::string& name,
		const OperationCredentials& credentials, bool removeDirectory);
	// Requires all issued references to have been released. Destruction alone
	// leaves an active snapshot, which resumeDevelopment must refuse.
	// A post-rename error poisons this instance but can leave a coherent clean
	// checkpoint. Explicit development resume revalidates that checkpoint; it
	// cannot prove the previous close returned success. Inspect closeStatus().
	int close();
};
}
#endif
