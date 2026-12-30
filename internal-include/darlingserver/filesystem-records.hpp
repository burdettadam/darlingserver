#ifndef _DARLINGSERVER_FILESYSTEM_RECORDS_HPP_
#define _DARLINGSERVER_FILESYSTEM_RECORDS_HPP_

#include <darlingserver/utility.hpp>
#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <sys/stat.h>
#include <vector>

namespace DarlingServer::Filesystem::Records {

using VolumeId = std::array<uint8_t, 16>;
using GenerationId = std::array<uint8_t, 32>;
struct Domain {
	VolumeId volume;
	GenerationId generation;
};
// Exact format-1 development publisher manifest bytes. Presence selects the
// read-only published-generation record contract, not authenticated admission.
using DevelopmentGenerationDigest = std::array<uint8_t, 32>;

// Closed identity domains for the native request, not mount recipes or grants.
// Export preserves the historical AT_EMPTY_PATH contract. IdentityOnly adds
// AT_HANDLE_FID and makes no promise of opening an object by its handle.
enum class NativeHandleProfile : uint8_t { Export = 1, IdentityOnly = 2 };
bool validNativeHandleProfile(NativeHandleProfile profile) noexcept;

// Complete opaque identity. Names, native owners, inode numbers and a mount ID
// never replace this key. The IDs are explicit component inputs, not proof of
// trusted image admission. No production authority is created by this module.
struct Key {
	VolumeId volume{};
	GenerationId generation{};
	int32_t type = 0;
	std::vector<uint8_t> bytes;
	NativeHandleProfile handleProfile = NativeHandleProfile::Export;
	bool operator==(const Key& other) const;
	bool operator!=(const Key& other) const { return !(*this == other); }
	bool operator<(const Key& other) const;
};

enum class Kind : uint8_t { Regular = 1, Directory = 2, Symlink = 3 };
struct Metadata {
	Kind kind;
	uint32_t uid;
	uint32_t gid;
	uint16_t mode;
	uint64_t contentRevision;
	bool operator==(const Metadata& other) const;
};
struct Record {
	Key key;
	Metadata metadata;
	uint64_t logicalLinks;
	// Reporting only. Object selection always uses the full opaque key.
	uint64_t fileNumber = 0;
};
struct Edge {
	Key parent;
	std::string name;
	Key target;
	bool operator==(const Edge& other) const;
	bool operator<(const Edge& other) const;
};
struct Snapshot {
	VolumeId volume{};
	GenerationId generation{};
	Key root;
	uint64_t sequence = 0;
	bool clean = false;
	bool readOnly = false;
	std::vector<Record> records;
	std::vector<Edge> edges;
	NativeHandleProfile handleProfile = NativeHandleProfile::Export;
	std::optional<DevelopmentGenerationDigest> developmentGeneration;
	bool writableFileNumbers = false;
};

constexpr size_t maxObjects = 16385;
// One new record per create transaction. Reserve the entire seed range
// so pruning unlinked records at clean close cannot recycle a number.
constexpr uint64_t fileNumberBase = 16384;
static_assert(maxObjects == fileNumberBase + 1, "DLMREC04 reserves a fixed seed range");
constexpr size_t maxEdges = 16384;
constexpr size_t maxBytes = 32 * 1024 * 1024;
constexpr size_t maxHandleBytes = 256;
constexpr unsigned maxDepth = 64;
constexpr size_t maxRelativePathBytes = 4096;

bool validName(const std::string& name);
bool validKey(const Key& key);
int captureKey(int borrowedFd, const VolumeId& volume, const GenerationId& generation,
	Key& output, uint64_t& liveMountId);
int captureKey(int borrowedFd, const VolumeId& volume, const GenerationId& generation,
	NativeHandleProfile profile, Key& output, uint64_t& liveMountId);
// Preflight one prospective edge against an existing valid graph, before an
// object has a native key. Whole candidate-graph validation remains required.
int validateChildPath(const Snapshot& snapshot, const Key& parent, const std::string& name, bool directory);
int validate(const Snapshot& snapshot);
int encode(const Snapshot& snapshot, std::vector<uint8_t>& output);
int decode(const std::vector<uint8_t>& bytes, Snapshot& output);

// Per-instance component control only; no process-global syscall replacement.
// A failure is a negative native errno. Callbacks must not reenter the volume.
enum class FaultPoint { RecordWrite, RecordWritten, RecordSync, RecordRename,
	RecordRenamed, StoreSync, BeforeNativeMutation, AfterNativeMutation, NativeSync };
class Faults {
public:
	virtual ~Faults() = default;
	virtual int at(FaultPoint point) noexcept = 0;
};

// Internal storage owner. Authority's exact same graph/operation logic uses
// either the ordinary test backing or the private native writer channel.
class Backend {
public:
	virtual ~Backend() = default;
	virtual int status() const = 0;
	virtual int read(Snapshot&) = 0;
	virtual int publish(const Snapshot&) = 0;
	virtual int fault(FaultPoint) const noexcept = 0;
	virtual bool publicationRenamed() const noexcept = 0;
};

// Bounded atomic snapshot publication, not a transaction over native data and
// records and not a trusted metadata publisher. The ordinary owner can tamper
// with its store. Production protection/admission remains unavailable.
class Store : public Backend {
	FD _directory;
	FD _current;
	// The exact observed active bytes and native stamp, not a fresh fstat
	// baseline on every operation. An uncertain post-rename result leaves
	// this absent until an explicit close and reopen.
	struct Observation {
		struct stat native{};
		std::array<uint8_t, 32> checksum{};
	};
	std::optional<Observation> _currentObservation;
	dev_t _device = 0;
	ino_t _inode = 0;
	uid_t _owner = 0;
	gid_t _group = 0;
	int directoryStatus() const;
	std::shared_ptr<Faults> _faults;
	bool _publicationRenamed = false;
public:
	Store() = default;
	Store(Store&&) = default;
	Store& operator=(Store&&) = default;
	Store(const Store&) = delete;
	Store& operator=(const Store&) = delete;
	static int openAt(int borrowedDirectory, bool fresh, std::shared_ptr<Faults> faults, Store& output);
	int status() const override { return directoryStatus(); }
	int read(Snapshot& output) override;
	int publish(const Snapshot& snapshot) override;
	int fault(FaultPoint point) const noexcept override;
	bool publicationRenamed() const noexcept override { return _publicationRenamed; }
};

}
#endif
