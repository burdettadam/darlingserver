#ifndef _DARLINGSERVER_FILESYSTEM_AUTHORITY_HPP_
#define _DARLINGSERVER_FILESYSTEM_AUTHORITY_HPP_

#include <darlingserver/filesystem-records.hpp>
#include <darlingserver/readonly-guest-stat-policy.hpp>
#include <darlingserver/recorded-statfs.h>
#include <darlingserver/native-work.hpp>
#include <functional>
#include <memory>
#include <map>
#include <optional>

namespace DarlingServer::Filesystem {
namespace Records { class WriterChannel; }

struct AuthorityState;
struct AuthorityReference;
class PublishedGeneration;
class ErofsGeneration;
class ComposefsGeneration;
class Object;
class StartupWritableSession;
class ReadableObject;

// Size and SHA-256 retained from the authenticated immutable generation's
// payload manifest. This is never synthesized by observing current file bytes.
struct ImmutablePayload {
	uint64_t size = 0;
	std::array<uint8_t, 32> digest{};
};

// A restricted candidate has immutable authored identity and payload, but
// is not a grant to activate set-ID credentials. That requires separately
// established startup/retirement evidence from the Process.
enum class ExecutablePrivilegePolicy : uint8_t { OrdinaryOnly = 1, RestrictedCandidate = 2 };

// One authority-issued image and the installation record that authorized it.
// Only immutable executable preparation can construct this owner. Native file
// ownership never supplies these guest IDs, mode bits or content identity.
class ExecutableImage {
	friend class FilesystemAuthority;
	std::shared_ptr<const ReadableObject> _source;
	Records::Key _key;
	Records::Metadata _metadata;
	ImmutablePayload _payload;
	ExecutablePrivilegePolicy _policy;
	ExecutableImage(std::shared_ptr<const ReadableObject> source, Records::Key key,
		Records::Metadata metadata, ImmutablePayload payload, ExecutablePrivilegePolicy policy):
		_source(std::move(source)), _key(std::move(key)), _metadata(metadata), _payload(payload), _policy(policy) {}
public:
	const std::shared_ptr<const ReadableObject>& source() const noexcept { return _source; }
	const Records::Key& key() const noexcept { return _key; }
	const Records::Metadata& metadata() const noexcept { return _metadata; }
	const ImmutablePayload& payload() const noexcept { return _payload; }
	ExecutablePrivilegePolicy policy() const noexcept { return _policy; }
};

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
	Records::NativeHandleProfile handleProfile = Records::NativeHandleProfile::Export;
	bool writableFileNumbers = false;
	// Local to this development session. Never inferred from stored numbers.
	std::optional<GuestReportingSelection> writableReporting = std::nullopt;
};
// Independently retained by the trusted development producer on the same
// mounted view. Includes the empty root path and every name of each object.
// Pins prove correspondence only. They supply neither metadata nor access.
using WritableObjectPins = std::map<std::string, std::shared_ptr<const Object>>;
struct ExplicitSeed {
	std::string path; // Empty is the required root declaration; otherwise exact relative names.
	Records::Metadata metadata;
};
// Native backing observations from the same fstat used for nativeSize.
// These are neither installation-authored guest timestamps nor guest stat
// layout values. In particular a record-only chmod/chown need not change
// the backing ctime, and compressed backing allocation need not match a
// guest filesystem's allocation policy. No native owner or inode is used.
struct BackingTimestamp {
	int64_t seconds;
	int64_t nanoseconds;
};
struct BackingStatObservations {
	BackingTimestamp accessTime;
	BackingTimestamp modificationTime;
	BackingTimestamp changeTime;
	int64_t allocatedBlocks512;
	int64_t preferredBlockSize;
	// Queried only for explicitly selected reporting policy. No fallback from ctime.
	std::optional<BackingTimestamp> birthTime = std::nullopt;
	std::optional<int> birthStatus = std::nullopt; // zero, negative native errno, or not queried
};
// A reporting identity within one explicitly assigned, read-only authority.
// Use device for the future st_dev / volume fsid device component and fileId
// for stat/getattrlist object identity. Never use these in place of Records::Key
// for admission or as proof of a persistent or cross-generation identity.
struct ReadonlyGuestObjectIdentity {
	int32_t device;
	uint64_t fileId;
};
struct ReadonlyDirectoryEntry {
	uint64_t fileId;
	Records::Kind kind;
	std::string name;
};
struct RecordedStatus {
	Records::Key key;
	Records::Metadata metadata;
	uint64_t logicalLinks;
	uint64_t nativeSize;
	// Absent for a default/synthetic status; successful authority status
	// always supplies the actual backing observation. No birth-time or
	// guest flags/device/inode value is inferred from it.
	std::optional<BackingStatObservations> backing = std::nullopt;
	// One-based ordinal in the validated, strictly key-ordered read-only
	// record set. Hard-link aliases share it. Meaningful only with this exact
	// key set and volume/generation domain; not a public inode or a promise of
	// stability across remounts. Mutable records cannot use a shifting rank.
	std::optional<uint64_t> readOnlyObjectOrdinal = std::nullopt;
	// Absent until a trusted internal caller assigns the device before the
	// first retained reference is issued. No guest-supplied assignment.
	std::optional<ReadonlyGuestObjectIdentity> readOnlyGuestIdentity = std::nullopt;
	std::optional<ReadonlyGuestStatPolicy> readOnlyGuestStatPolicy = std::nullopt;
	// Local to one development store. No public device or stat projection.
	std::optional<uint64_t> writableFileNumber = std::nullopt;
	std::optional<GuestReportingSelection> writableReporting = std::nullopt;
};
enum class ComponentState { ActiveDevelopment, Poisoned, Closed };
enum class CloseStatus { NotAttempted, ReferencesOutstanding, FailedBeforeRename,
	IndeterminateAfterRename, Confirmed };
enum class DataAccess { Read, Write, ReadWrite };
enum class CredentialBasis { Effective, Real };
enum class WritePlacement { Offset, Append };
enum class WritePublication { NotAttempted, Confirmed, Unconfirmed };

// Internal progress evidence, including errors after a real native write.
// transferred counts bytes reported by pwrite, not a rollback guarantee when
// it reports an error. Unconfirmed publication may already have renamed the
// record snapshot. A missing authorityState means Process admission refused
// before reaching an authority. This is not a public syscall return type.
struct CountedWriteOutcome {
	int error = 0;
	size_t requested = 0, transferred = 0;
	uint64_t startOffset = 0;
	bool offsetSelected = false, nativeAttempted = false;
	WritePublication publication = WritePublication::NotAttempted;
	std::optional<ComponentState> authorityState;
};

// Copying this internal reference retains the same admitted component record.
// No descriptor is exposed: all data writes stay inside revision accounting.
class RecordedReference {
	std::shared_ptr<AuthorityReference> _reference;
	friend struct AuthorityState;
	friend class FilesystemAuthority;
public:
	RecordedReference() = default;
	bool sameObject(const RecordedReference& other) const noexcept;
	// An exec replay must retain its table grant, even if a second open
	// resolves to the same node. Two empty slots also compare equal.
	bool sameReference(const RecordedReference& other) const noexcept {
		return _reference == other._reference;
	}
	void reset() noexcept { _reference.reset(); }
	explicit operator bool() const noexcept { return bool(_reference); }
};

// A complete bounded *component* for a caller-owned subtree or a typed immutable
// image investigation. No startup registration, trusted-generation
// admission, guest syscall adapter, FD adoption or activation exists.
// Component-name operations are serialized; out-of-band native mutations are
// unsupported and detected mismatches withdraw reads as well as mutations.
class FilesystemAuthority {
	friend class PathContext;
	std::shared_ptr<AuthorityState> _state;
	// Resolve installer expectations against the already admitted record graph.
	int startupKey(const std::vector<std::string>& components, const Records::VolumeId& volume,
		const Records::GenerationId& generation, Records::Key& output) const;
	int validateMountPoint(const RecordedReference& covered, const FilesystemAuthority& writable);
	static int constructDevelopmentBound(int root, int stage, int store, const ComponentVolume& volume,
		bool fresh, const std::vector<ExplicitSeed>& seeds, const Records::DevelopmentGenerationDigest& binding,
		std::function<int(std::vector<Records::Key>&, std::vector<std::shared_ptr<const Object>>&)> capturePins,
		std::function<int()> revalidate, std::shared_ptr<Records::Faults> faults, FilesystemAuthority& output);
	static int constructDevelopmentGeneration(const PublishedGeneration& generation,
		int stage, int store, const Records::VolumeId& volume, Records::NativeHandleProfile profile,
		bool fresh, std::shared_ptr<Records::Faults> faults, FilesystemAuthority& output);
	// Closed implementation seam used only by the consuming typed image joins.
	// Callbacks share the captured root; neither a raw root nor caller-authored
	// snapshots can enter this path through the public interface.
	static int constructImmutableBound(const Records::Snapshot& snapshot, uint64_t mountId,
		std::function<int(const Records::Key&, bool, FD&)> openObject,
		std::function<int(const Records::Key&, ImmutablePayload&)> payload,
		std::function<int()> confinement, FilesystemAuthority& output,
		std::optional<ReadonlyGuestReportingSelection> reporting = std::nullopt);
	NativeWorkOutcome prepareExecutableImageImpl(const NativeWorkContext& work, const RecordedReference& object,
		const OperationCredentials& credentials, uint64_t maximumSize, std::optional<ExecutablePrivilegePolicy> required,
		std::shared_ptr<const ExecutableImage>& output);
	int createImpl(const RecordedReference& directory, const std::string& name,
		const OperationCredentials& credentials, Records::Kind kind, uint16_t mode,
		const std::string& symlinkTarget, DataAccess initialAccess, RecordedReference& output, bool retained);
	int linkImpl(const RecordedReference& sourceDirectory, const std::string& sourceName,
		const RecordedReference& targetDirectory, const std::string& targetName,
		const OperationCredentials& credentials, bool retained, const RecordedReference* expectedSource);
	int renameImpl(const RecordedReference& sourceDirectory, const std::string& sourceName,
		const RecordedReference& targetDirectory, const std::string& targetName,
		const OperationCredentials& credentials, bool retained,
		const RecordedReference* expectedSource, const RecordedReference* expectedTarget);
	int removeImpl(const RecordedReference& directory, const std::string& name,
		const OperationCredentials& credentials, bool removeDirectory, bool retained,
		const RecordedReference* expectedObject);
	static int seedProtectedBackend(int root, int stage, std::unique_ptr<Records::Backend> writer,
		const ComponentVolume& volume, const std::vector<ExplicitSeed>& seed,
		const WritableObjectPins& pins, FilesystemAuthority& output);
	static int resumeProtectedBackend(int root, int stage, std::unique_ptr<Records::Backend> writer,
		const ComponentVolume& volume, const WritableObjectPins& pins, FilesystemAuthority& output);
	static int joinStartupBackend(int data, int stage, std::unique_ptr<Records::Backend> writer,
		const ComponentVolume& volume, const std::vector<ExplicitSeed>* seed,
		std::function<int(const Records::Snapshot&, WritableObjectPins&)> capturePins,
		std::function<int(int,int)> rootProof, FilesystemAuthority& output);
public:
	FilesystemAuthority() = default;
	// Selecting writable reporting requires complete object pins on both
	// seed and resume. Resume still uses the clean store's metadata and edges.
	static int seedDevelopment(int borrowedRoot, int borrowedPrivateStage, int borrowedStore,
		const ComponentVolume& volume, const std::vector<ExplicitSeed>& seed,
		std::shared_ptr<Records::Faults> faults, FilesystemAuthority& output,
		const WritableObjectPins* pins = nullptr);
	// For a pinned writable tree, expected may require an exact current
	// inventory (including content revisions). It can only veto a resume.
	static int resumeDevelopment(int borrowedRoot, int borrowedPrivateStage, int borrowedStore,
		const ComponentVolume& volume, std::shared_ptr<Records::Faults> faults, FilesystemAuthority& output,
		const WritableObjectPins* pins = nullptr, const std::vector<ExplicitSeed>* expected = nullptr);
	// Explicit native owner join, not a guest RPC or production activation.
	// Keep the same full inventory/pin validation and mutation sequence;
	// the only persistent backing is the authenticated private channel.
	static int seedProtectedWritable(int borrowedRoot, int borrowedPrivateStage,
		std::unique_ptr<Records::WriterChannel> writer, const ComponentVolume& volume,
		const std::vector<ExplicitSeed>& seed, const WritableObjectPins& pins,
		FilesystemAuthority& output);
	static int resumeProtectedWritable(int borrowedRoot, int borrowedPrivateStage,
		std::unique_ptr<Records::WriterChannel> writer, const ComponentVolume& volume,
		const WritableObjectPins& pins, FilesystemAuthority& output);
	// Consumes the whole native startup plan, including on refusal. No
	// descriptor, metadata or inventory can be substituted after the drop.
	int joinStartupWritable(StartupWritableSession&& session);
	// Read-only development join. The exact root and declarations
	// come from one retained published input; no alternate root is accepted.
	// A production generation cannot use these routes. Resume requires a clean
	// V3 checkpoint with the same exact manifest, identities and metadata;
	// unbound legacy records are not promoted or migrated by either route.
	static int seedDevelopmentGeneration(const PublishedGeneration& generation,
		int borrowedPrivateStage, int borrowedStore, const Records::VolumeId& volume,
		Records::NativeHandleProfile profile, std::shared_ptr<Records::Faults> faults,
		FilesystemAuthority& output);
	static int resumeDevelopmentGeneration(const PublishedGeneration& generation,
		int borrowedPrivateStage, int borrowedStore, const Records::VolumeId& volume,
		Records::NativeHandleProfile profile, std::shared_ptr<Records::Faults> faults,
		FilesystemAuthority& output);
	// Dormant, read-only component join after the capture process has completed
	// its selected permanent native privilege drop. Success consumes generation;
	// any refusal leaves both inputs unchanged. No persistent record Store or
	// production activation is created. Object and path references retain the
	// single captured root; each live data open retains its own read descriptor.
	static int constructErofsInvestigation(ErofsGeneration&& generation, FilesystemAuthority& output);
	static int constructComposefsInvestigation(ComposefsGeneration&& generation, FilesystemAuthority& output,
		std::optional<ReadonlyGuestReportingSelection> reporting = std::nullopt);
	static int productionActivationStatus() noexcept;
	// Check an explicit positive guest device against every native-visible
	// mount in the current mount namespace. This never allocates or reserves.
	static int validateReadonlyGuestDevice(int32_t device);
	ComponentState state() const noexcept;
	CloseStatus closeStatus() const noexcept;
	// Development-only reporting binding before issuing retained objects or
	// PathContexts. The caller owns namespace uniqueness. Protected Composefs
	// startup separately validates native mount devices and holds a kernel
	// mount-namespace reservation. No automatic allocation or persistent registry.
	// Same assignment is idempotent; a different one is always refused.
	// A resumed/new authority must be explicitly bound again.
	// An optional explicit policy can be bound atomically with this device,
	// or added to the same device before the first reference. Once present
	// the policy cannot change; an omitted policy never clears it.
	int bindReadonlyGuestDevice(int32_t device, std::optional<ReadonlyGuestStatPolicy> policy = std::nullopt);
	bool owns(const RecordedReference& object) const noexcept;
	int root(RecordedReference& output);
	int lookup(const RecordedReference& directory, const std::string& name,
		const OperationCredentials& credentials, RecordedReference& output);
	int status(const RecordedReference& object, RecordedStatus& output);
	NativeWorkOutcome status(const NativeWorkContext& work, const RecordedReference& object, RecordedStatus& output);
	int readlink(const RecordedReference& object, std::string& output);
	NativeWorkOutcome readlink(const NativeWorkContext& work, const RecordedReference& object, std::string& output);
	int access(const RecordedReference& directory, const std::string& name,
		const OperationCredentials& credentials, int mask);
	int open(const RecordedReference& directory, const std::string& name,
		const OperationCredentials& credentials, DataAccess access, RecordedReference& output);
	// Internal pathname-layer route. Search only the retained directory actually
	// traversed, using this operation's credentials. Legacy component-name entry
	// points above retain their conservative whole-ancestry policy.
	int searchRetainedDirectory(const RecordedReference& directory,
		const OperationCredentials& credentials, CredentialBasis basis);
	NativeWorkOutcome searchRetainedDirectory(const NativeWorkContext& work, const RecordedReference& directory,
		const OperationCredentials& credentials, CredentialBasis basis);
	// Final-directory read admission uses effective guest credentials and the
	// ordinary native rights of the owner. It exports only a retained record.
	int openDirectoryRetained(const RecordedReference& directory,
		const OperationCredentials& credentials, RecordedReference& output);
	// Authority-owned directory spelling, reconstructed from validated edges.
	// The caller chooses a bound including NUL; output changes only on success.
	int directoryPath(const RecordedReference& directory, size_t capacity, std::string& output);
	// Bounded immediate children of the immutable record graph. Dot entries
	// are included; positions are entry boundaries, never native offsets.
	// A zero limit queries the total without materializing any names.
	int directoryEntries(const RecordedReference& directory, uint64_t position, size_t limit,
		std::vector<ReadonlyDirectoryEntry>& output, uint64_t& total);
	NativeWorkOutcome directoryEntries(const NativeWorkContext& work, const RecordedReference& directory,
		uint64_t position, size_t limit, std::vector<ReadonlyDirectoryEntry>& output, uint64_t& total);
	int filesystemStatus(const RecordedReference& object, darling_recorded_statfs& output);
	int parentRetainedDirectory(const RecordedReference& directory,
		const OperationCredentials& credentials, CredentialBasis basis, RecordedReference& output);
	NativeWorkOutcome parentRetainedDirectory(const NativeWorkContext& work, const RecordedReference& directory,
		const OperationCredentials& credentials, CredentialBasis basis, RecordedReference& output);
	int lookupRetained(const RecordedReference& directory, const std::string& name,
		const OperationCredentials& credentials, CredentialBasis basis, RecordedReference& output);
	NativeWorkOutcome lookupRetained(const NativeWorkContext& work, const RecordedReference& directory,
		const std::string& name, const OperationCredentials& credentials, CredentialBasis basis, RecordedReference& output);
	// The path layer already searched the selected prefix. Access checks the
	// retained final object with the explicit credential basis; it grants no
	// future open permission. Existing callers retain real-ID/non-link behavior.
	int accessRetained(const RecordedReference& object, const OperationCredentials& credentials, int mask,
		CredentialBasis basis = CredentialBasis::Real, bool literalSymlink = false);
	NativeWorkOutcome accessRetained(const NativeWorkContext& work, const RecordedReference& object,
		const OperationCredentials& credentials, int mask,
		CredentialBasis basis = CredentialBasis::Real, bool literalSymlink = false);
	// Prepare a bounded ordinary executable snapshot from a typed immutable
	// source. Final execution uses effective IDs and at least one execute bit.
	// The returned bytes additionally require read permission; execute-only and
	// set-ID images remain unsupported. No execution or credential grant occurs.
	int prepareExecutable(const RecordedReference& object, const OperationCredentials& credentials,
		uint64_t maximumSize, ReadableObject& output, uint64_t& imageSize);
	// The Process adapter keeps the image and metadata together through the
	// exact checkout and replacement. This existing route issues OrdinaryOnly.
	// Restricted preparation has its own explicit internal entry below.
	int prepareExecutableImage(const RecordedReference& object, const OperationCredentials& credentials,
		uint64_t maximumSize, std::shared_ptr<const ExecutableImage>& output);
	// Controlled native work retains the same authority transaction and output
	// rules. Its stop outcome is internal; the Process adapter chooses its
	// existing admission/publication status rather than a cancellation errno.
	NativeWorkOutcome prepareExecutableImage(const NativeWorkContext& work, const RecordedReference& object,
		const OperationCredentials& credentials, uint64_t maximumSize, std::shared_ptr<const ExecutableImage>& output);
	// The supervised caller may stage either class. Select it only from
	// the immutable record pinned with the payload, never from RPC input.
	NativeWorkOutcome prepareSupervisedExecutableImage(const NativeWorkContext& work, const RecordedReference& object,
		const OperationCredentials& credentials, uint64_t maximumSize, std::shared_ptr<const ExecutableImage>& output);
	// Internal staging only: require the same authenticated immutable source,
	// recorded set-ID bits, read/execute permission and sealed expected bytes.
	// No RPC selects this route, and no credential activation follows from it.
	NativeWorkOutcome prepareRestrictedExecutableCandidate(const NativeWorkContext& work, const RecordedReference& object,
		const OperationCredentials& credentials, uint64_t maximumSize, std::shared_ptr<const ExecutableImage>& output);
	// Rechecks the directory, final permissions and expected identity under one
	// volume lock. A different managed leaf returns ESTALE without poisoning;
	// a missing name returns ENOENT. No descriptor or cached grant is exported.
	int openRetained(const RecordedReference& directory, const std::string& name,
		const RecordedReference& expectedObject, const OperationCredentials& credentials,
		DataAccess access, RecordedReference& output);
	NativeWorkOutcome openRetained(const NativeWorkContext& work, const RecordedReference& directory,
		const std::string& name, const RecordedReference& expectedObject,
		const OperationCredentials& credentials, DataAccess access, RecordedReference& output);
	int read(const RecordedReference& object, uint64_t offset, size_t size, std::vector<uint8_t>& output);
	NativeWorkOutcome read(const NativeWorkContext& work, const RecordedReference& object,
		uint64_t offset, size_t size, std::vector<uint8_t>& output);
	// Flush an open regular file without changing its offset or record revision.
	int syncFile(const RecordedReference& object);
	int write(const RecordedReference& object, const OperationCredentials& credentials,
		uint64_t offset, const std::vector<uint8_t>& bytes);
	// One counted native transfer, retaining positive short-write progress.
	// Append selects EOF and writes inside the same volume lock. The legacy
	// all-or-error write above deliberately keeps its existing contract.
	CountedWriteOutcome writeCounted(const RecordedReference& object, const OperationCredentials& credentials,
		uint64_t offset, WritePlacement placement, const std::vector<uint8_t>& bytes);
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
	// Path consumers have already searched their prefix. These routes recheck
	// current permissions on the retained parents, then share the same locked
	// mutation/accounting core as the legacy whole-ancestry entry points above.
	// Source/destination expectations pin a selection, not a permission grant.
	// An empty rename target explicitly requires absence; a different managed
	// leaf returns ESTALE before mutation. Exclusive create/link retain EEXIST.
	int createRetained(const RecordedReference& directory, const std::string& name,
		const OperationCredentials& credentials, Records::Kind kind, uint16_t mode,
		const std::string& symlinkTarget, DataAccess initialAccess, RecordedReference& output);
	int linkRetained(const RecordedReference& sourceDirectory, const std::string& sourceName,
		const RecordedReference& expectedSource, const RecordedReference& targetDirectory,
		const std::string& targetName, const OperationCredentials& credentials);
	int renameRetained(const RecordedReference& sourceDirectory, const std::string& sourceName,
		const RecordedReference& expectedSource, const RecordedReference& targetDirectory,
		const std::string& targetName, const RecordedReference& expectedTarget,
		const OperationCredentials& credentials);
	int removeRetained(const RecordedReference& directory, const std::string& name,
		const RecordedReference& expectedObject, const OperationCredentials& credentials,
		bool removeDirectory);
	// Requires all issued references to have been released. Immutable image
	// investigation close retires its root without publishing a record Store.
	// Development destruction alone leaves an active snapshot, which
	// resumeDevelopment must refuse.
	// A post-rename error poisons this instance but can leave a coherent clean
	// checkpoint. Explicit development resume revalidates that checkpoint; it
	// cannot prove the previous close returned success. Inspect closeStatus().
	int close();
};
}
#endif
