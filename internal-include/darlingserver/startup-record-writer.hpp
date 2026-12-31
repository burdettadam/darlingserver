// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/filesystem-writer-channel.hpp>

namespace DarlingServer::Filesystem::Records {

// Native startup transaction. Invoke only in the single-threaded server
// parent, AFTER cloning the waiting guest and BEFORE permanently dropping
// native root. Configuration names an administrator-provisioned directory and
// exclusive nonroot native writer identity, never an RPC/prefix-derived path.
// The child inherits no guest, mount, root, memory or launchd descriptors.
class StartupRecordWriter {
	FD _endpoint, _writerLifetime;
	WriterPeer _writer{};
	pid_t _authority = -1;
	uid_t _authorityUid = 0;
	gid_t _authorityGid = 0;
public:
	// The channel owns its original lifetime pin. Keep an independent
	// close-on-exec reference for orderly server shutdown, never a PID lookup.
	class Reaper {
		friend class StartupRecordWriter;
		FD _child;
	public:
		int waitForClose();
	};
	int verifyStartupChildren(pid_t init, int initPin, pid_t expectedTracer = 0) const;
	int reportStartupChildren(FD channel, pid_t init, int initPin, pid_t expectedTracer = 0) const;
	int retain(Reaper& output) const;
	StartupRecordWriter() = default;
	StartupRecordWriter(const StartupRecordWriter&) = delete;
	StartupRecordWriter& operator=(const StartupRecordWriter&) = delete;
	// The startup handoff is single-use and cannot migrate to another process.
	static int launch(const char* absoluteParent, const std::string& leaf,
		uid_t writerUid, gid_t writerGid, uid_t authorityUid, gid_t authorityGid,
		bool fresh, StartupRecordWriter& output);
	// Same parent after its irreversible native drop, NNP and nondumpability.
	// Failure retires the candidate; no ordinary record-store fallback.
	int take(std::unique_ptr<WriterChannel>& output);
	// Before channel handoff, only the original launch owner can reap.
	int cancelPending();
	void retire() noexcept;
	bool pending() const noexcept { return _authority > 0; }
};
}
