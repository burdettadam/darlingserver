#ifndef _DARLINGSERVER_FILESYSTEM_OPEN_DESCRIPTION_HPP_
#define _DARLINGSERVER_FILESYSTEM_OPEN_DESCRIPTION_HPP_

#include <darlingserver/filesystem-authority.hpp>
#include <bitset>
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

// One selected directory stream. The retained object remains in ProcessState;
// aliases share flags, record position and issued cookies in this description.
class DirectoryOpenDescription {
	friend class DarlingServer::Process;
	std::timed_mutex _mutex;
	DescriptionFlags _flags = DescriptionFlags::None;
	bool _nonblocking = false;
	uint64_t _position = 0;
	std::bitset<Records::maxEdges + 3> _issuedCookies{1};
	class PreparedOperation {
		friend class DarlingServer::Process;
		enum class Stage { Empty, RecordsPrepared, RecordsAccepted, BaseAccepted, SeekPrepared, Failed, Committed };
		DirectoryOpenDescription& _description;
		std::unique_lock<std::timed_mutex> _lock;
		NativeWorkOutcome _admission;
		uint64_t _begin = 0, _next = 0;
		int _readyStatus() const noexcept;
		size_t _expectedBytes = 0;
		uint32_t _layout = 0;
		Stage _stage = Stage::Empty;
		explicit PreparedOperation(DirectoryOpenDescription& description);
		PreparedOperation(const NativeWorkContext& work, DirectoryOpenDescription& description);
		NativeWorkOutcome admission() const noexcept { return _admission; }
		int prepare(FilesystemAuthority& authority, const RecordedReference& object,
			uint32_t layout, uint64_t requested, std::vector<uint8_t>& output);
		NativeWorkOutcome prepare(const NativeWorkContext& work, FilesystemAuthority& authority,
			const RecordedReference& object, uint32_t layout, uint64_t requested, std::vector<uint8_t>& output);
		int seek(FilesystemAuthority& authority, const RecordedReference& object,
			int64_t offset, SeekOrigin origin, uint64_t& output);
		NativeWorkOutcome seek(const NativeWorkContext& work, FilesystemAuthority& authority,
			const RecordedReference& object, int64_t offset, SeekOrigin origin, uint64_t& output);
		int acceptRecords(size_t transferred, int error) noexcept;
		int acceptBase(size_t transferred, int error) noexcept;
		int commit() noexcept;
	};
};

// One regular-file open description. Independent opens create independent
// instances; duplicate entries share this instance. Directory anchors retain
// RecordedReference directly and never pretend to be regular data grants.
class RegularOpenDescription {
	friend class DarlingServer::Process;
	FilesystemAuthority _authority;
	RecordedReference _object;
	const DataAccess _access;
	mutable std::timed_mutex _mutex;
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
		std::unique_lock<std::timed_mutex> _lock;
		NativeWorkOutcome _admission;
		uint64_t _offset = 0;
		DescriptionFlags _flags = DescriptionFlags::None;
		int _readyStatus() const noexcept;
		Kind _kind = Kind::Empty;
		size_t _availableRead = 0;
		explicit PreparedOperation(RegularOpenDescription& description);
		PreparedOperation(const NativeWorkContext& work, RegularOpenDescription& description);
		NativeWorkOutcome admission() const noexcept { return _admission; }
		// Preparation fetches trusted bytes without selecting cursor progress.
		// A trusted owner may accept at most that vector's size, exactly once.
		// This count is not a guest acknowledgment or proof of memory delivery.
		// Invalid acceptance preserves the pending read for a valid correction.
		int prepareRead(size_t size, std::vector<uint8_t>& output);
		NativeWorkOutcome prepareRead(const NativeWorkContext& work, size_t size, std::vector<uint8_t>& output);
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
		std::unique_lock<std::timed_mutex> _lock;
		NativeWorkOutcome _admission;
		const bool _positional;
		uint64_t _offset = 0;
		int _readyStatus() const noexcept;
		size_t _remaining = 0;
		CountedReadOperation(RegularOpenDescription& description, bool positional, uint64_t offset);
		CountedReadOperation(const NativeWorkContext& work, RegularOpenDescription& description,
			bool positional, uint64_t offset);
		NativeWorkOutcome admission() const noexcept { return _admission; }
		int prepareChunk(size_t size, std::vector<uint8_t>& output);
		NativeWorkOutcome prepareChunk(const NativeWorkContext& work, size_t size, std::vector<uint8_t>& output);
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
