// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <darlingserver/filesystem-object.hpp>
#include <darlingserver/filesystem-records.hpp>

namespace DarlingServer::Filesystem::Records {

// Native startup must provision an exclusive writer identity, different from
// all guest native identities. This type is only the writer's storage
// component: it accepts no guest RPC, authenticates no request and grants no
// guest ownership or credential authority.
struct WriterIdentity {
	uid_t writerUid = 0;
	gid_t writerGid = 0;
	uid_t guestUid = 0;
	gid_t guestGid = 0;
	// Pinned by trusted native startup before it creates the writer.
	uint64_t userNamespaceDevice = 0, userNamespaceInode = 0;
	uint64_t mountNamespaceDevice = 0, mountNamespaceInode = 0;
};

class ProtectedWriterStore {
	Store _store;
	Object _parent, _directory;
	std::string _parentPath, _leaf;
	WriterIdentity _identity{};
	pid_t _pid = -1;
	bool _renamed = false;
	bool _poisoned = false;
	int status() const;
public:
	ProtectedWriterStore() = default;
	ProtectedWriterStore(ProtectedWriterStore&&) = default;
	ProtectedWriterStore& operator=(ProtectedWriterStore&&) = default;
	ProtectedWriterStore(const ProtectedWriterStore&) = delete;
	ProtectedWriterStore& operator=(const ProtectedWriterStore&) = delete;

	// A root-controlled physical parent must already contain the private
	// 0700 writer-owned directory. Neither path nor identity comes from guests.
	static int open(const char* absoluteParent, const std::string& leaf,
		const WriterIdentity& identity, bool fresh, ProtectedWriterStore& output);
	int read(Snapshot& output);
	int publish(const Snapshot& snapshot);
	bool publicationRenamed() const noexcept { return _renamed; }
};

}
