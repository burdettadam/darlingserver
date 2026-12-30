// SPDX-License-Identifier: GPL-3.0-or-later
// Disposable native VM only. The fixture supplies independent inventory
// digests, a private store and an isolated copy of the selected installation.
#include <darlingserver/startup-composefs-coordinator.hpp>
#include <darlingserver/startup-writable-session.hpp>
#include <darlingserver/metadata-parser.hpp>
#include <grp.h>
#include <sys/prctl.h>
#include <sys/wait.h>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;

int main(int argc, char** argv) {
	if (argc != 3 || getuid() || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)) return 1;
	StartupWritableSession::Host host{{}, {501,501,501,501,{},0022},
		"/ownership/private-data", "/ownership", "bootstrap-store", 60000, 60000};
	if (!MetadataParsing::decodeDigest(argv[1], host.inventoryDigest)) return 2;
	StartupComposefsRequest request;
	StartupWritableSession session;
	auto prepare = [&] {
		return session.prepareInstalled("/var/lib/darling/composefs", 1000, 1000, {}, host, request);
	};
	int error = prepare();
	if (std::string_view(argv[2]) != "join") {
		if (!error || request || session.pending()) return 3;
		if (std::string_view(argv[2]) == "stale") return error == -ESTALE ? 0 : 4;
		if (std::string_view(argv[2]) == "collision") return error == -EBUSY ? 0 : 5;
		if (std::string_view(argv[2]) == "unreported") return error == -ENODATA ? 0 : 6;
		return std::string_view(argv[2]) == "invalid" && error == -EINVAL ? 0 : 7;
	}
	if (error) return -error;
	Records::Domain image{};
	if (!session.pending() || request.installedImageDomain(image) || prepare() != -EBUSY) return 8;
	// Exercise the writer handoff separately from mounting the image.
	request = StartupComposefsRequest();
	if (setgroups(0, nullptr) || setresgid(1000,1000,1000) || setresuid(1000,1000,1000) ||
			prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)) return 9;
	std::unique_ptr<const PathContext::Installation> mount;
	if ((error = session.finish(mount))) return -error;
	if (!mount || session.pending() || mount->image.volume != image.volume ||
			mount->image.generation != image.generation || mount->writable.volume == image.volume ||
			mount->components != std::vector<std::string>{"private","var","run","sudo"} ||
			mount->search.realUid != 501) return 10;
	auto data = mount->data;
	RecordedReference root;
	RecordedStatus status{};
	if (data.root(root) || data.status(root,status) || status.metadata.uid || status.metadata.gid ||
			status.metadata.mode != 0711 || status.key.volume != mount->writable.volume ||
			status.key.generation != mount->writable.generation ||
			data.chown(root,mount->search,501,501) != -EPERM) return 11;
	root.reset();
	if (data.close() || data.closeStatus() != CloseStatus::Confirmed) return 13;
	int result = 0;
	return waitpid(-1, &result, 0) > 0 && WIFEXITED(result) && !WEXITSTATUS(result) ? 0 : 12;
}
