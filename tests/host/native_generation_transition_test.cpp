// The orchestration is actual production code. Native privilege, capability
// changes and image capture are an explicit model; only its descriptor custody
// is real. This fixture never manufactures a protected generation.
#include <darlingserver/native-generation-transition.hpp>

#include <array>
#include <cstdio>
#include <cstdint>
#include <fcntl.h>
#include <linux/capability.h>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <vector>

namespace {
unsigned failures, checks;
void check(bool value, const std::string& label) {
	++checks;
	std::printf("%s: %s\n", value ? "PASS" : "FAIL", label.c_str());
	if (!value) ++failures;
}
void require(bool value) { if (!value) throw std::logic_error("invalid native transition model ordering"); }
struct Terminal { int error; };
enum class Failure { None, Error, Allocation, Unexpected };
constexpr unsigned targetUser = 12345, targetGroup = 23456;
constexpr uint64_t captureCaps = (uint64_t{1} << CAP_DAC_READ_SEARCH) | (uint64_t{1} << CAP_SYS_ADMIN);
const std::array<const char*, 14> expectedSteps = {
	"preflight", "block signals", "supplementary groups", "group IDs", "effective user",
	"restrict capabilities", "confine empty", "verify prepared", "capture", "verify prepared",
	"commit user IDs", "clear capabilities", "verify final", "restore signals",
};

struct NativeModel {
	Failure failure = Failure::None;
	unsigned failAt = 99, step = 0, retirements = 0, sourceOpens = 0, confinementChanges = 0;
	unsigned real = 0, effective = 0, saved = 0, filesystem = 0;
	unsigned group = 0, filesystemGroup = 0;
	int resetDumpability = 1, dumpable = 0, owned = -1, lastOwned = -1;
	uint64_t effectiveCaps = ~uint64_t{0}, permittedCaps = ~uint64_t{0};
	bool signalsBlocked = false, groupsSet = false, confined = false, final = false;
	std::vector<std::string> events;

	~NativeModel() { if (owned >= 0) close(owned); }
	int after(const char* name) {
		events.emplace_back(name);
		require(step < expectedSteps.size() && events.back() == expectedSteps[step]);
		unsigned here = step++;
		if (here != failAt) return 0;
		if (failure == Failure::Allocation) throw std::bad_alloc();
		if (failure == Failure::Unexpected) throw std::runtime_error("modeled native error");
		return failure == Failure::Error ? -EACCES : 0;
	}
	int preflight() { require(owned == -1 && !sourceOpens); return after("preflight"); }
	int blockSignals() {
		int error = after("block signals");
		if (!error) signalsBlocked = true;
		return error;
	}
	int setSupplementaryGroups() { require(signalsBlocked); groupsSet = true; return after("supplementary groups"); }
	int setGroupIds() {
		require(owned == -1 && !sourceOpens && groupsSet);
		group = filesystemGroup = targetGroup; dumpable = resetDumpability;
		return after("group IDs");
	}
	int setEffectiveUser() {
		require(owned == -1 && !sourceOpens && group == targetGroup);
		effective = filesystem = targetUser; effectiveCaps = 0; dumpable = resetDumpability;
		return after("effective user");
	}
	int restrictCapabilities() {
		require(real == 0 && saved == 0 && effective == targetUser && filesystem == targetUser);
		effectiveCaps = permittedCaps = captureCaps;
		return after("restrict capabilities");
	}
	int confineEmptyProcess() {
		require(owned == -1 && !sourceOpens && !confined);
		dumpable = 0; confined = true; ++confinementChanges;
		return after("confine empty");
	}
	int verifyPrepared() {
		require(signalsBlocked && confined && !dumpable && real == 0 && saved == 0 &&
			effective == targetUser && filesystem == targetUser && group == targetGroup &&
			filesystemGroup == targetGroup && effectiveCaps == captureCaps && permittedCaps == captureCaps);
		return after("verify prepared");
	}
	int capture() {
		require(confined && !dumpable && signalsBlocked && confinementChanges == 1 && !sourceOpens);
		owned = lastOwned = open("/dev/null", O_RDONLY | O_CLOEXEC);
		require(owned >= 0); ++sourceOpens;
		return after("capture");
	}
	int commitUserIds() {
		require(owned >= 0 && confined && !dumpable && effective == targetUser && filesystem == targetUser);
		real = saved = targetUser;
		// Linux's normal zero-to-all-nonzero UID capability fixup.
		effectiveCaps = permittedCaps = 0;
		return after("commit user IDs");
	}
	int clearCapabilities() { effectiveCaps = permittedCaps = 0; return after("clear capabilities"); }
	int verifyFinal() {
		require(owned >= 0 && !dumpable && signalsBlocked && confinementChanges == 1 &&
			real == targetUser && effective == targetUser && saved == targetUser && filesystem == targetUser &&
			group == targetGroup && filesystemGroup == targetGroup && !effectiveCaps && !permittedCaps);
		final = true; return after("verify final");
	}
	int restoreSignals() {
		require(final); int error = after("restore signals");
		if (!error) signalsBlocked = false;
		return error;
	}
	void retire() noexcept { ++retirements; if (owned >= 0) close(owned); owned = -1; }
	[[noreturn]] void terminate(int error) { require(retirements == 1 && owned == -1); throw Terminal{error}; }
};

void successes() {
	for (int reset : {0, 1, 2}) {
		NativeModel native; native.resetDumpability = reset;
		int result = DarlingServer::Detail::captureWithNativeTransition(native);
		check(result == 0 && native.step == expectedSteps.size() && native.final && !native.signalsBlocked &&
			native.sourceOpens == 1 && native.confinementChanges == 1 && !native.retirements &&
			native.owned >= 0 && fcntl(native.owned, F_GETFD) == FD_CLOEXEC,
			"modeled success captures only after confinement despite native reset policy " + std::to_string(reset));
	}
}
void failuresAtEveryBoundary() {
	for (Failure failure : {Failure::Error, Failure::Allocation, Failure::Unexpected}) {
		for (unsigned at = 0; at < expectedSteps.size(); ++at) {
			NativeModel native; native.failure = failure; native.failAt = at;
			int result = 0; bool terminated = false;
			try { result = DarlingServer::Detail::captureWithNativeTransition(native); }
			catch (const Terminal& terminal) { result = terminal.error; terminated = true; }
			int expected = failure == Failure::Error ? -EACCES : failure == Failure::Allocation ? -ENOMEM : -EIO;
			bool closed = native.lastOwned < 0 || (fcntl(native.lastOwned, F_GETFD) == -1 && errno == EBADF);
			check(result == expected && native.step == at + 1 && closed &&
				(at < 2 ? !terminated && !native.retirements && !native.sourceOpens && !native.signalsBlocked :
				 terminated && native.retirements == 1 && native.owned == -1),
				"failure kind " + std::to_string(static_cast<unsigned>(failure)) + " at " + std::to_string(at) +
				" (" + expectedSteps[at] + ") preserves preflight or retires terminally");
		}
	}
}
}

int main() {
	try { successes(); failuresAtEveryBoundary(); }
	catch (const std::exception& error) { std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1; }
	std::printf("Native transition model: %u checks, %u failures; no privileged capture claimed\n", checks, failures);
	return failures ? 1 : 0;
}
