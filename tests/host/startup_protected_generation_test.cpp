// SPDX-License-Identifier: GPL-3.0-or-later
// Compile the actual startup ownership helper against an explicit model
// capsule. The model owns an ordinary /dev/null descriptor and cannot mint a
// production ProtectedGeneration. It models the reader's confinement result;
// actual native-root capture/namespace checks belong to the reader tests.
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <system_error>
#include <type_traits>
#include <unistd.h>
#include <utility>

static unsigned checks, failures, modelChecks, restrictCalls, permissiveCalls;
static int modelFailure;
static bool failDumpabilityRead;
static void check(bool value, const char* message) {
	++checks;
	if (!value) ++failures;
	std::printf("%s: %s\n", value ? "PASS" : "FAIL", message);
}
static void require(bool value, const char* message) {
	if (value) return;
	std::fprintf(stderr, "BLOCKED: %s (errno %d)\n", message, errno);
	std::exit(2);
}

// Fault only one PR_GET_DUMPABLE endpoint used by the model. Every other call is
// forwarded to the kernel, including the observation in the model capsule.
extern "C" int __real_prctl(int, ...);
extern "C" int __wrap_prctl(int option, ...) {
	va_list arguments;
	va_start(arguments, option);
	const auto a = va_arg(arguments, unsigned long);
	const auto b = va_arg(arguments, unsigned long);
	const auto c = va_arg(arguments, unsigned long);
	const auto d = va_arg(arguments, unsigned long);
	va_end(arguments);
	if (option == PR_GET_DUMPABLE && failDumpabilityRead) {
		failDumpabilityRead = false;
		errno = EACCES;
		return -1;
	}
	if (option == PR_SET_DUMPABLE) {
		if (a == 0) {
			++restrictCalls;
		} else if (a == 1) ++permissiveCalls;
	}
	return __real_prctl(option, a, b, c, d);
}

// This replacement exists only in this test translation unit. No private
// constructor, root marker, credential observation or syscall result is
// injected into the production reader.
#define _DARLINGSERVER_IMAGE_GENERATION_HPP_
namespace DarlingServer::Filesystem {
// The new factory is declared but never invoked or modeled by this fixture.
struct ProtectedGenerationSelection;
struct GuestOwner;
class ProtectedGeneration {
	int _descriptor = -1;
	pid_t _capturePid = 0;
public:
	ProtectedGeneration() = default;
	~ProtectedGeneration() { if (_descriptor >= 0) close(_descriptor); }
	ProtectedGeneration(const ProtectedGeneration&) = delete;
	ProtectedGeneration& operator=(const ProtectedGeneration&) = delete;
	ProtectedGeneration(ProtectedGeneration&& other) noexcept:
		_descriptor(std::exchange(other._descriptor, -1)), _capturePid(other._capturePid) {}
	ProtectedGeneration& operator=(ProtectedGeneration&& other) noexcept {
		if (this == &other) return *this;
		if (_descriptor >= 0) close(_descriptor);
		_descriptor = std::exchange(other._descriptor, -1);
		_capturePid = other._capturePid;
		return *this;
	}
	static ProtectedGeneration model() {
		ProtectedGeneration value;
		value._descriptor = open("/dev/null", O_RDONLY | O_CLOEXEC);
		require(value._descriptor >= 0, "ordinary model descriptor");
		value._capturePid = getpid();
		return value;
	}
	explicit operator bool() const noexcept { return _descriptor >= 0; }
	int descriptorForModelTest() const { return _descriptor; }
	int confinementStatus() const {
		++modelChecks;
		if (getpid() != _capturePid) return -EPERM;
		if (modelFailure) return modelFailure;
		int state = prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL);
		return state < 0 ? -errno : state == 0 ? 0 : -EPERM;
	}
};
}

#include <darlingserver/startup-protected-generation.hpp>

// Exercise the exact pre-worker transfer used by Server, through its existing
// friendship. This is a model Server entry point, not a native Server startup.
namespace DarlingServer {
class Server {
public:
	static StartupProtectedGeneration take(StartupProtectedGeneration&& prepared) {
		return StartupProtectedGeneration::checkedForServer(std::move(prepared));
	}
};
}

using DarlingServer::StartupProtectedGeneration;
using DarlingServer::Filesystem::ProtectedGeneration;
static_assert(!std::is_copy_constructible_v<StartupProtectedGeneration>);
static_assert(!std::is_copy_assignable_v<StartupProtectedGeneration>);
static_assert(std::is_nothrow_move_constructible_v<StartupProtectedGeneration>);
static_assert(std::is_nothrow_move_assignable_v<StartupProtectedGeneration>);

int main() {
	const uid_t uid = getuid();
	const gid_t gid = getgid();
	require(uid != 0 && gid != 0, "ordinary native identity for startup helper tests");
	std::puts("SCOPE: actual startup helper; model capsule; native ordinary IDs/dumpability/fork/FD lifetime");
	require(prctl(PR_SET_DUMPABLE, 1UL, 0UL, 0UL, 0UL) == 0, "initial ordinary dumpability");
	const unsigned initialPermissive = permissiveCalls;
	StartupProtectedGeneration emptyOwner;
	ProtectedGeneration empty;
	const ProtectedGeneration* visible = reinterpret_cast<const ProtectedGeneration*>(1);
	check(StartupProtectedGeneration::prepare(std::move(empty), 0, 0, emptyOwner) == 0 &&
		!emptyOwner && emptyOwner.get(visible) == 0 && !visible && modelChecks == 0 &&
		prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) == 1,
		"empty handoff preserves ordinary state and exposes no capsule");

	auto source = ProtectedGeneration::model();
	const int descriptor = source.descriptorForModelTest();
	StartupProtectedGeneration prepared;
	check(StartupProtectedGeneration::prepare(std::move(source), uid, gid, prepared) == -EPERM &&
		source && !prepared && prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) == 1 && restrictCalls == 0,
		"dumpable model input is refused without repairing its earlier exposure");
	require(prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) == 0, "establish ordinary model confinement");
	failDumpabilityRead = true;
	check(StartupProtectedGeneration::prepare(std::move(source), uid, gid, prepared) == -EACCES &&
		source && !prepared && fcntl(descriptor, F_GETFD) >= 0,
		"model confinement observation failure preserves both owners and source descriptor");
	check(StartupProtectedGeneration::prepare(std::move(source), uid + 1, gid, prepared) == -EPERM && source && !prepared,
		"actual native UID must match the intended final UID");
	check(StartupProtectedGeneration::prepare(std::move(source), uid, gid + 1, prepared) == -EPERM && source && !prepared,
		"actual native GID must match the intended final GID");
	check(StartupProtectedGeneration::prepare(std::move(source), 0, gid, prepared) == -EINVAL &&
		StartupProtectedGeneration::prepare(std::move(source), uid, static_cast<gid_t>(-1), prepared) == -EINVAL && source && !prepared,
		"root and invalid intended IDs cannot receive a populated handoff");
	modelFailure = -ENOTSUP;
	check(StartupProtectedGeneration::prepare(std::move(source), uid, gid, prepared) == -ENOTSUP && source && !prepared,
		"reader confinement refusal is propagated without transferring ownership");
	modelFailure = 0;
	check(StartupProtectedGeneration::prepare(std::move(source), uid, gid, prepared) == 0 && !source && prepared &&
		prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) == 0 && fcntl(descriptor, F_GETFD) >= 0,
		"successful model handoff moves the sole owner under existing non-dumpability");
	check(prepared.get(visible) == 0 && visible && visible->descriptorForModelTest() == descriptor,
		"confined owner exposes its exact model capsule");

	const unsigned beforeBusy = restrictCalls;
	auto second = ProtectedGeneration::model();
	check(StartupProtectedGeneration::prepare(std::move(second), uid, gid, prepared) == -EBUSY && second && prepared &&
		StartupProtectedGeneration::prepare(std::move(empty), uid, gid, prepared) == -EBUSY &&
		restrictCalls == beforeBusy && permissiveCalls == initialPermissive,
		"occupied output rejects replacement before any dumpability change");
	StartupProtectedGeneration anotherEmpty;
	check(StartupProtectedGeneration::prepare(std::move(empty), 0, 0, anotherEmpty) == 0 &&
		prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) == 0 && permissiveCalls == initialPermissive,
		"a second empty owner cannot make a retained capsule dumpable");

	modelFailure = -EPERM;
	check(prepared.get(visible) == -EPERM && !visible && prepared,
		"changed reader confinement clears caller output and retains ownership");
	bool refused = false;
	try { auto serverOwner = DarlingServer::Server::take(std::move(prepared)); }
	catch (const std::system_error& error) { refused = error.code().value() == EPERM; }
	check(refused && prepared && fcntl(descriptor, F_GETFD) >= 0,
		"pre-worker Server transfer rejects changed confinement without consuming input");
	modelFailure = 0;
	{
		auto serverOwner = DarlingServer::Server::take(std::move(prepared));
		check(serverOwner && !prepared && serverOwner.get(visible) == 0 && visible,
			"pre-worker transfer moves a confined model capsule into Server ownership");
		std::fflush(nullptr);
		pid_t child = fork();
		require(child >= 0, "fork model ownership control");
		if (child == 0) {
			const ProtectedGeneration* result = visible;
			_exit(serverOwner.get(result) == -EPERM && !result ? 0 : 1);
		}
		int status;
		require(waitpid(child, &status, 0) == child, "reap model ownership control");
		check(WIFEXITED(status) && WEXITSTATUS(status) == 0 && serverOwner.get(visible) == 0 && visible,
			"fork copy refuses model captured-PID mismatch while parent remains usable");
		require(prctl(PR_SET_DUMPABLE, 1UL, 0UL, 0UL, 0UL) == 0, "ordinary model confinement revocation");
		check(serverOwner.get(visible) == -EPERM && !visible,
			"actual dumpability change prevents subsequent model capsule exposure");
		require(prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) == 0, "restore ordinary model confinement");
	}
	check(fcntl(descriptor, F_GETFD) == -1 && errno == EBADF,
		"final Server owner destruction closes the retained model descriptor");
	std::printf("RESULT: %u checks, %u failures; no native-root capture exercised\n", checks, failures);
	return failures ? 1 : 0;
}
