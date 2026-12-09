#ifndef _DARLINGSERVER_FILESYSTEM_OPEN_DESCRIPTION_HPP_
#define _DARLINGSERVER_FILESYSTEM_OPEN_DESCRIPTION_HPP_

#include <darlingserver/filesystem-authority.hpp>
#include <mutex>

namespace DarlingServer { class Process; }
namespace DarlingServer::Filesystem {

// Private development values, not Darwin or native fcntl flag encodings.
enum class DescriptionFlags : uint32_t { None = 0, Append = 1 };
enum class SeekOrigin { Begin, Current, End };
struct OpenDescriptionStatus {
	uint64_t offset = 0;
	DataAccess access = DataAccess::Read;
	DescriptionFlags flags = DescriptionFlags::None;
};

// A selected directory has identity and shared status, but no regular-data
// cursor or enumeration grant. Its retained object remains in ProcessState.
class DirectoryOpenDescription {
	friend class DarlingServer::Process;
	std::mutex _mutex;
	DescriptionFlags _flags = DescriptionFlags::None;
	bool _nonblocking = false;
};

// One regular-file open description. Independent opens create independent
// instances; duplicate entries share this instance. Directory anchors retain
// RecordedReference directly and never pretend to be regular data grants.
class RegularOpenDescription {
	friend class DarlingServer::Process;
	FilesystemAuthority _authority;
	RecordedReference _object;
	const DataAccess _access;
	mutable std::mutex _mutex;
	uint64_t _offset = 0;
	DescriptionFlags _flags = DescriptionFlags::None;
	// Kept separate so older APPEND-only status and mutation APIs retain their
	// exact representation. The typed descriptor API shares this same mutex.
	bool _nonblocking = false;
	RegularOpenDescription(FilesystemAuthority authority, DataAccess access);
	static int prepare(FilesystemAuthority authority, DataAccess access, std::shared_ptr<RegularOpenDescription>& output);
	// Called once before publication, with storage already prepared before a
	// possible create. No allocation or native operation occurs while binding.
	void bind(const RecordedReference& object) noexcept;
	// Hold the shared description while preparing a possible cursor/flag
	// change. Process can recheck its admission after native I/O, then commit
	// without allocation or native work under its publication locks. Dropping
	// an uncommitted operation preserves the description's previous state.
	class PreparedOperation {
		friend class RegularOpenDescription;
		friend class DarlingServer::Process;
		enum class Kind { Empty, ReadPending, ReadAccepted, OtherMutation };
		RegularOpenDescription& _description;
		std::unique_lock<std::mutex> _lock;
		uint64_t _offset;
		DescriptionFlags _flags;
		Kind _kind = Kind::Empty;
		size_t _availableRead = 0;
		explicit PreparedOperation(RegularOpenDescription& description);
		// Preparation fetches trusted bytes without selecting cursor progress.
		// A trusted owner may accept at most that vector's size, exactly once.
		// This count is not a guest acknowledgment or proof of memory delivery.
		// Invalid acceptance preserves the pending read for a valid correction.
		int prepareRead(size_t size, std::vector<uint8_t>& output);
		int acceptRead(size_t transferred) noexcept;
		int seek(int64_t offset, SeekOrigin origin, uint64_t& output);
		int status(OpenDescriptionStatus& output) const;
		int setFlags(DescriptionFlags flags);
		void commit() noexcept;
	};
	// One public read can span bounded source chunks and captured vectors.
	// The same description mutex stays owned for the entire call. Only actual
	// native delivery may accept progress; a later failure preserves that prefix.
	// This does not change PreparedOperation's one pending-read contract.
	class CountedReadOperation {
		friend class DarlingServer::Process;
		RegularOpenDescription& _description;
		std::unique_lock<std::mutex> _lock;
		const bool _positional;
		uint64_t _offset;
		size_t _remaining = 0;
		CountedReadOperation(RegularOpenDescription& description, bool positional, uint64_t offset);
		int prepareChunk(size_t size, std::vector<uint8_t>& output);
		int acceptDelivery(size_t transferred) noexcept;
		void commit() noexcept;
	};
public:
	int read(size_t size, std::vector<uint8_t>& output);
	CountedWriteOutcome write(const OperationCredentials& credentials, const std::vector<uint8_t>& bytes);
	CountedWriteOutcome writeAt(const OperationCredentials& credentials, uint64_t offset, const std::vector<uint8_t>& bytes);
	int seek(int64_t offset, SeekOrigin origin, uint64_t& output);
	// In-memory description state remains inspectable after authority poison;
	// it neither reads file data nor reactivates the authority. Seek and data
	// operations still require the authority. closeOnExec belongs to an entry.
	int status(OpenDescriptionStatus& output) const;
	int setFlags(DescriptionFlags flags);
};
}
#endif
