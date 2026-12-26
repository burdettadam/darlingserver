// SPDX-License-Identifier: GPL-3.0-or-later
// Real startup owner, legacy reader and native descriptors. Positive Composefs
// admission requires the separate protected native profile; no capture stub or
// fabricated selected image is used here.
#include <darlingserver/startup-filesystem.hpp>
#include <darlingserver/startup-composefs-coordinator.hpp>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <system_error>
#include <type_traits>
#include <unistd.h>
#include <utility>

namespace DarlingServer {
// Access the production owner's closed seam; this test supplies no Process
// substitute, credentials, selected backing or successful authority capture.
class Server {
public:
	static int select(const StartupFilesystem& owner, Filesystem::PathContext& output) {
		return owner.selectForProcess(output);
	}
	static int initial(const StartupFilesystem& owner, pid_t process) {
		return owner.initialProcessStatus(process);
	}
	static int legacy(const StartupFilesystem& owner, pid_t process) {
		return owner.legacyCheckinStatus(process, -1);
	}
};
}

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;
static unsigned checks;
static void require(bool condition, const char* text) {
	if (!condition) { std::fprintf(stderr, "BLOCKED: %s (errno=%d)\n", text, errno); std::exit(2); }
}
static void check(bool condition, const char* text) {
	++checks;
	if (!condition) { std::fprintf(stderr, "FAIL: %s (errno=%d)\n", text, errno); std::exit(1); }
	std::printf("PASS: %s\n", text);
}
static size_t descriptors() {
	DIR* directory = opendir("/proc/self/fd");
	require(directory != nullptr, "read actual descriptor inventory");
	size_t count = 0;
	while (auto* entry = readdir(directory))
		if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) ++count;
	require(closedir(directory) == 0, "close descriptor inventory");
	return count;
}
static FD directory(const std::string& path) {
	require(mkdir(path.c_str(), 0700) == 0, "create owned fixture directory");
	FD result(open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	require(result.fd() >= 0, "open owned fixture directory");
	return result;
}
static void write(const std::string& path, const std::string& bytes) {
	std::ofstream stream(path);
	stream << bytes;
	stream.close();
	require(bool(stream), "write actual legacy fixture bytes");
}
static bool sameObject(int a, int b) {
	struct stat left{}, right{};
	return fstat(a, &left) == 0 && fstat(b, &right) == 0 &&
		left.st_dev == right.st_dev && left.st_ino == right.st_ino;
}

static_assert(!std::is_copy_constructible_v<StartupFilesystem>);
static_assert(!std::is_copy_assignable_v<StartupFilesystem>);
static_assert(std::is_nothrow_move_constructible_v<StartupFilesystem>);
static_assert(std::is_nothrow_move_assignable_v<StartupFilesystem>);

int main(int argc, char** argv) {
	require(argc == 2 && getuid() != 0 && getgid() != 0, "ordinary native user and explicit fixture required");
	const std::string fixture = argv[1];
	const size_t baseline = descriptors();
	{
		FD lower = directory(fixture + "/lower"), prefix = directory(fixture + "/prefix"),
			catalogs = directory(fixture + "/catalogs");
		write(fixture + "/lower/payload", "legacy bytes\n");
		write(fixture + "/catalogs/core.json",
			"{\"format\":1,\"kind\":\"darling-guest-metadata-declarations\",\"component\":\"core\","
			"\"coverage\":\"partial\",\"runtime_admitted\":false,\"entries\":[{\"path\":\"payload\","
			"\"type\":\"file\",\"uid\":123,\"gid\":456,\"mode\":\"0600\"}]}");
		{
			InstallationDeclarations untrusted;
			check(InstallationDeclarations::loadAt(lower.fd(), catalogs.fd(), untrusted) == 0 &&
				untrusted.state() == InstallationDeclarations::State::Loaded && untrusted.size() == 1,
				"actual ordinary catalog remains valid untrusted declaration input");
			DeclaredObject object;
			check(untrusted.bind("payload", object) == 0 && object.declaration().uid == 123 &&
				object.declaration().gid == 456 && object.declaration().mode == 0600 && !object.protectedInput(),
				"explicit guest values are preserved separately from native ownership");
		}
		const size_t opened = descriptors();
		{
			auto startup = StartupDirectories::captureRootKernelOverlay(lower.fd(), prefix.fd());
			require(startup.available(), "retain actual legacy directory pair");
			auto expected = InstallationDeclarations::load(startup, (fixture + "/catalogs").c_str());
			check(expected.state() == InstallationDeclarations::State::Unavailable && expected.nativeError() < 0,
				"production reader refuses caller-owned ordinary catalog ancestry");
			StartupFilesystem owner(std::move(startup), {}, {}, (fixture + "/catalogs").c_str());
			check(owner.source() == StartupFilesystem::Source::Legacy && owner.status() == 0 &&
				owner.legacyDeclarations().state() == expected.state() &&
				owner.legacyDeclarations().nativeError() == expected.nativeError(),
				"server startup preserves the real legacy declaration result without admitting authority");
			check(!startup.available() && owner.directories().available() &&
				sameObject(lower.fd(), owner.directories().installedLower()->descriptor()) &&
				sameObject(prefix.fd(), owner.directories().assembledPrefix()->descriptor()) && descriptors() == opened + 2,
				"startup moves the exact legacy pair without extra retained descriptors");
			PathContext selected;
			check(Server::select(owner, selected) == -ENOENT && !selected.root() &&
				Server::initial(owner, getpid()) == -ENOENT,
				"legacy declarations supply neither a selected Process context nor initial identity");
			check(!Server::legacy(owner, getpid()), "ordinary legacy check-in needs no supervisor pin");
			const ProtectedGeneration* protectedInput = reinterpret_cast<const ProtectedGeneration*>(1);
			check(owner.protectedGeneration(protectedInput) == 0 && !protectedInput,
				"an absent protected capsule stays absent through the owner");
			StartupFilesystem moved(std::move(owner));
			check(moved.source() == StartupFilesystem::Source::Legacy && moved.status() == 0 &&
				owner.source() == StartupFilesystem::Source::Empty && owner.status() == -ENOENT &&
				!owner.directories().available() && Server::select(owner, selected) == -ENOENT,
				"move construction retires the old owner without duplicating retained state");
			StartupFilesystem replacement(StartupDirectories::unregistered(RunMode::Mode::NonRoot), {}, {}, nullptr);
			replacement = std::move(moved);
			check(replacement.source() == StartupFilesystem::Source::Legacy && replacement.directories().available() &&
				moved.source() == StartupFilesystem::Source::Empty && descriptors() == opened + 2,
				"move assignment preserves only the selected source owner's directory pair");
			// Exercise the intentional alias case without asking the compiler
			// to diagnose a direct accidental self-move expression.
			auto* sameOwner = &replacement;
			replacement = std::move(*sameOwner);
			check(replacement.status() == 0 && descriptors() == opened + 2,
				"self-move preserves the live startup owner");
		}
		check(descriptors() == opened, "final startup owner retirement releases both legacy directory references");
	}
	check(descriptors() == baseline, "ordinary reader and ownership controls retire every descriptor");
	for (auto mode : {RunMode::Mode::Root, RunMode::Mode::Rootless, RunMode::Mode::NonRoot}) {
		StartupFilesystem unavailable(StartupDirectories::unregistered(mode), {}, {}, nullptr);
		check(unavailable.source() == StartupFilesystem::Source::Legacy && unavailable.status() == 0 &&
			unavailable.legacyDeclarations().state() == InstallationDeclarations::State::StartupUnavailable &&
			unavailable.legacyDeclarations().nativeError() == -ENOTSUP,
			"unregistered startup remains explicit and does not open a catalog pathname");
	}
	{
		int pair[2];
		require(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0, "create owned child readiness socket");
		FD parent(pair[0]), childSocket(pair[1]);
		pid_t child = fork();
		require(child >= 0, "fork bounded readiness child");
		if (!child) { char ready; _exit(read(childSocket.fd(), &ready, 1) == 1 ? 0 : 1); }
		StartupComposefsChild guard;
		require(StartupComposefsChild::adopt(child, parent.fd(), guard) == 0, "adopt actual waiting child");
		StartupFilesystem detached({}, {}, {}, nullptr);
		check(detached.releaseChild(guard) == -ESTALE && guard,
			"an unbound filesystem cannot release or consume a waiting child");
		const size_t beforeNull = descriptors();
		check(guard.prepareNullDevice() == 0 && descriptors() == beforeNull + 1,
			"waiting child owns one checked private null capability before startup selection");
		const size_t guarded = descriptors();
		bool refused = false;
		try { StartupFilesystem inconsistent({}, {}, {}, nullptr, &guard); }
		catch (const std::system_error& error) { refused = error.code().value() == EINVAL; }
		check(refused && guard && descriptors() == guarded,
			"legacy selection refuses a guarded selected child without consuming its lifetime or null capability");
		guard.retire();
		int status = 0;
		check(!guard && waitpid(child, &status, WNOHANG) < 0 && errno == ECHILD,
			"refused child remains owned and is reaped through the original guard");
	}
	check(descriptors() == baseline && FilesystemAuthority::productionActivationStatus() == -EOPNOTSUPP,
		"all actual descriptors retire without global guest authority activation");
	std::printf("%u startup filesystem checks passed\n", checks);
	return 0;
}
