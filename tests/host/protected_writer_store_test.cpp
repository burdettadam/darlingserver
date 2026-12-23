// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/filesystem-protected-writer.hpp>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/prctl.h>
#include <unistd.h>

using namespace DarlingServer::Filesystem::Records;
static void require(bool value, const char* message, int result = 0) {
	if (!value) { std::fprintf(stderr, "FAIL: %s (%d)\n", message, result); std::exit(1); }
	std::printf("PASS: %s\n", message);
}
static Snapshot initial() {
	Snapshot s; s.volume[0] = 1; s.generation[0] = 2;
	s.root = Key{s.volume, s.generation, 1, {1}};
	s.sequence = 1; s.clean = true;
	s.records = {{s.root, {Kind::Directory, 0, 0, 0755, 1}, 2}};
	return s;
}
int main(int argc, char** argv) {
	if (argc != 11) return 64;
	WriterIdentity id{};
	id.writerUid = std::stoul(argv[3]); id.writerGid = std::stoul(argv[4]);
	id.guestUid = std::stoul(argv[5]); id.guestGid = std::stoul(argv[6]);
	id.userNamespaceDevice = std::stoull(argv[7]); id.userNamespaceInode = std::stoull(argv[8]);
	id.mountNamespaceDevice = std::stoull(argv[9]); id.mountNamespaceInode = std::stoull(argv[10]);
	ProtectedWriterStore store;
	require(prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0, "fixture process nondumpable");
	std::string mode = argv[1], parent = argv[2];
	if (mode == "deny") {
		require(ProtectedWriterStore::open(parent.c_str(), "store", id, false, store) == -EPERM,
			"native guest identity cannot open protected writer storage");
		return 0;
	}
	auto wrong = id; wrong.guestUid = wrong.writerUid;
	require(ProtectedWriterStore::open(parent.c_str(), "store", wrong, false, store) == -EPERM,
		"writer identity cannot equal native guest identity");
	wrong = id; wrong.userNamespaceInode ^= 1;
	require(ProtectedWriterStore::open(parent.c_str(), "store", wrong, false, store) == -EPERM,
		"wrong trusted namespace pin refused");
	int result = ProtectedWriterStore::open((parent + "/unsafe").c_str(), "store", id, true, store);
	require(result == -EPERM, "writable parent cannot protect writer directory", result);
	result = ProtectedWriterStore::open(parent.c_str(), "store", id, mode == "seed", store);
	require(result == 0, "isolated writer opens root-controlled private backing", result);
	Snapshot snapshot;
	if (mode == "seed") snapshot = initial();
	else if (mode == "resume") {
		result = store.read(snapshot);
		require(result == 0 && snapshot.sequence == 1 && snapshot.records.front().metadata.uid == 0,
			"fresh writer process reloads persisted authored owner", result);
		snapshot.sequence++; snapshot.records.front().metadata.uid = 501;
	} else return 64;
	result = store.publish(snapshot);
	require(result == 0 && store.publicationRenamed(), "isolated writer publishes exact record bytes", result);
	Snapshot loaded;
	result = store.read(loaded);
	require(result == 0 && loaded.sequence == snapshot.sequence &&
		loaded.records.front().metadata.uid == snapshot.records.front().metadata.uid,
		"isolated writer reads matching owner and sequence", result);
	ProtectedWriterStore competing;
	result = ProtectedWriterStore::open(parent.c_str(), "store", id, false, competing);
	require(result == -EWOULDBLOCK || result == -EAGAIN, "independent writer cannot take active directory lock", result);
	return 0;
}
