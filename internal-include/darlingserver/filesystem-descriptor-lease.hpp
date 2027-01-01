#ifndef _DARLINGSERVER_FILESYSTEM_DESCRIPTOR_LEASE_HPP_
#define _DARLINGSERVER_FILESYSTEM_DESCRIPTOR_LEASE_HPP_

#include <darlingserver/inert-pipe.hpp>
#include <cstddef>
#include <cstdint>
#include <memory>

namespace DarlingServer { class Process; class Monitor; }
namespace DarlingServer::Filesystem {

constexpr size_t readonlyDescriptorPathCapacity = 4096;
constexpr size_t readonlyDescriptorReadLimit = 4096;

// An explicit routing result, never inferred from an operation's errno.
// Unrecognized FIFO objects are refused because their kernel type does not
// distinguish an ordinary pipe from a foreign or retired lease, including
// endpoints reopened through a native descriptor path. A separate Process-owned
// record positively identifies ordinary pipes created by the Server.
enum class ReadonlyDescriptorDisposition : uint32_t { Native = 0, Managed = 1, OwnedPipe = 2, SessionAccounting = 3, AssignedTerminal = 4, LocalStreamRead = 5 };

// Explicit recorded fields, not a Darwin stat structure. In particular no
// native owner, native inode, timestamp or device value is projected here.
struct ReadonlyDescriptorMetadata {
	uint32_t kind = 0, uid = 0, gid = 0, mode = 0;
	uint64_t size = 0, links = 0, contentRevision = 0;
};

// The owning Process table entry holds the existing object/description grant.
// This endpoint supplies only identity and lifetime. No backing descriptor,
// native data capability or serialized development handle reaches the client.
class ReadonlyDescriptorLease {
	friend class DarlingServer::Process;
	std::shared_ptr<InertPipe> _pipe;
	std::shared_ptr<Monitor> _monitor;
	bool _registered = false;
	explicit ReadonlyDescriptorLease(std::shared_ptr<InertPipe> pipe): _pipe(std::move(pipe)) {}
public:
	~ReadonlyDescriptorLease() noexcept;
	ReadonlyDescriptorLease(const ReadonlyDescriptorLease&) = delete;
	ReadonlyDescriptorLease& operator=(const ReadonlyDescriptorLease&) = delete;
};
}

#endif
