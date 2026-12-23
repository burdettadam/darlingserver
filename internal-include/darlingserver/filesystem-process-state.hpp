#ifndef _DARLINGSERVER_FILESYSTEM_PROCESS_STATE_HPP_
#define _DARLINGSERVER_FILESYSTEM_PROCESS_STATE_HPP_

#include <darlingserver/filesystem-path-resolver.hpp>
#include <darlingserver/filesystem-open-description.hpp>
#include <darlingserver/filesystem-descriptor-lease.hpp>
#include <darlingserver/filesystem-read-destination.hpp>
#include <darlingserver/native-pipe.hpp>
#include <darlingserver/native-null.hpp>
#include <array>
#include <optional>

namespace DarlingServer { class Process; class Thread; class StartupFilesystemIdentity; class BlockingCancellationDomain; }
namespace DarlingServer::Filesystem {

class ReadonlyDescriptorLease;

// Internal development names, never native descriptors or public guest FDs.
// All three fields must match the Process attachment that issued the handle.
struct DevelopmentHandle {
	uint64_t process = 0, attachment = 0, serial = 0;
};

class ProcessState {
	friend class DarlingServer::Process;
	static constexpr size_t maximumHandles = 256;
	static constexpr size_t maximumThreadDirectories = 64;
	struct Entry {
		uint64_t serial = 0;
		// closeOnExec belongs only to a DevelopmentHandle. Transport aliases
		// carry independent native FD_CLOEXEC bits outside this shared entry.
		bool reserved = false, closeOnExec = false;
		RecordedReference object;
		std::shared_ptr<RegularOpenDescription> description;
		std::shared_ptr<DirectoryOpenDescription> directoryDescription;
		// Present only for a selected readonly RPC lease. Its kernel aliases
		// share this single entry across selected exec; it is never named by
		// DevelopmentHandle. Last-writer HUP, not image replacement, reaps it.
		std::shared_ptr<ReadonlyDescriptorLease> lease;
		// Server-created native pipes share the bounded reservation table, but
		// carry no filesystem grant or development handle. One identity pin is
		// retained until Process retirement, even after exec or endpoint close.
		std::shared_ptr<NativePipe> nativePipe;
		uint32_t nativePipeAccess = NativePipe::readAccess | NativePipe::writeAccess;
	};
	struct ThreadDirectory {
		uint64_t identity = 0;
		std::weak_ptr<Thread> thread;
		PathContext context;
	};
	// Prepared outside native locks before successful exec publication. Moving
	// references here cannot allocate; their final owners retire after unlock.
	struct RetiredEntries {
		std::array<Entry, maximumHandles> handles;
		std::array<ThreadDirectory, maximumThreadDirectories> threadDirectories;
	};
	FilesystemAuthority authority;
	PathContext context;
	bool writableReporting = false;
	// Set only by the disposable stat fixture. Copying a table across fork
	// or retaining it through exec cannot transfer this reporting selection.
	struct StatFixtureSelection {
		uint64_t process = 0, thread = 0, execSequence = 0, imageSequence = 0;
		std::optional<Records::Key> directoryKey = std::nullopt;
		bool matches(uint64_t owner, uint64_t caller, uint64_t exec, uint64_t image) const noexcept {
			return process && process == owner && thread == caller &&
				execSequence == exec && imageSequence == image;
		}
	} publicStatFixture;
	// Only the closed Server startup join supplies this identity. It preserves
	// one selected immutable origin through repeated check-in and exact exec
	// completion; a development context cannot manufacture that provenance.
	std::shared_ptr<const DarlingServer::StartupFilesystemIdentity> startupIdentity;
	// One trusted startup resource, separate from issued descriptor entries.
	// It consumes no handle capacity and ordinary exec keeps the same owner.
	// Selected native fork has no authority to transfer this resource yet.
	std::shared_ptr<const DarlingServer::NativeNull> startupNull;
	uint16_t mask = 0;
	uint64_t attachment = 0, lastHandle = 0;
	size_t handleLimit = 0, threadDirectoryLimit = 0;
	std::array<Entry, maximumHandles> handles;
	std::array<ThreadDirectory, maximumThreadDirectories> threadDirectories;
	// These fields have no independent mutex. Only their owning Process may
	// access them, under its existing lock. Reference retirement happens later.
	static int prepare(PathContext context, uint16_t mask, size_t handles,
		size_t threadDirectories, std::shared_ptr<ProcessState>& output);
};

// A retained selection, built only by Process using its actual current task.
// No caller supplies OperationCredentials or imports a native descriptor.
class ProcessOperation {
	friend class DarlingServer::Process;
	std::shared_ptr<ProcessState> session;
	std::shared_ptr<Thread> thread;
	PathContext context;
	RecordedReference object;
	// A second pathname anchor is selected in the same credential/context
	// admission as object. No separately sampled operation is combined later.
	RecordedReference secondObject;
	std::shared_ptr<RegularOpenDescription> description;
	std::shared_ptr<DirectoryOpenDescription> directoryDescription;
	std::shared_ptr<ReadonlyDescriptorLease> lease;
	std::shared_ptr<NativePipe> nativePipe;
	uint32_t nativePipeAccess = 0;
	OperationCredentials credentials{};
	// Issued-attempt epoch invalidates admitted operations even if checkout
	// returns failure. Image identity changes only at native replacement.
	uint64_t threadIdentity = 0, execSequence = 0, imageSequence = 0;
	// Retained at the same selection point as the identities above. A late
	// queue admission observes retirement through this shared owner without
	// relying on a one-time scan of a Thread's accepted work list.
	std::shared_ptr<BlockingCancellationDomain> blockingDomain;
};
}
#endif
