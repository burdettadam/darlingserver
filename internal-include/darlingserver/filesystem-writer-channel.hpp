// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/filesystem-protected-writer.hpp>
#include <sys/types.h>

namespace DarlingServer::Filesystem::Records {

// Only trusted native startup may supply this endpoint and live peer PID and retained pidfd.
// The socketpair must be created before the authority is exposed to guests;
// never obtain either endpoint or peer identity from the guest RPC transport.
struct WriterPeer {
	pid_t pid = -1;
	uid_t uid = 0;
	gid_t gid = 0;
};

class WriterChannel final : public Backend {
	FD _socket, _peerLifetime;
	WriterPeer _peer{};
	pid_t _self = -1;
	uint64_t _serial = 0;
	bool _renamed = false;
	int exchange(uint32_t operation, const Snapshot* input, Snapshot* output);
public:
	WriterChannel() = default;
	WriterChannel(WriterChannel&&) = default;
	WriterChannel& operator=(WriterChannel&&) = default;
	WriterChannel(const WriterChannel&) = delete;
	WriterChannel& operator=(const WriterChannel&) = delete;
	// Enable kernel credentials on both ends before either endpoint can send.
	static int pair(FD& authority, FD& writer);
	static int adopt(FD endpoint, FD peerLifetime, const WriterPeer& peer, WriterChannel& output);
	// Runs in the separately confined writer process, never on a guest-facing
	// worker. An invalid peer, invalid packet or uncertain I/O retires the channel.
	// Optional private startup pipe is consumed only after peer and store
	// readiness checks; no guest-facing request can set it.
	static int serve(FD endpoint, FD peerLifetime, const WriterPeer& peer, ProtectedWriterStore& store,
		bool fresh, FD* startupReady = nullptr);
	int status() const override;
	int read(Snapshot& output) override;
	int publish(const Snapshot& snapshot) override;
	bool publicationRenamed() const noexcept override { return _renamed; }
	// Fault injection is deliberately not transported to the native writer.
	int fault(FaultPoint) const noexcept override { return 0; }
};
}
