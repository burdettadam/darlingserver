// SPDX-License-Identifier: GPL-3.0-or-later
// Real admission policy and shared Process phase gate, with bounded owner-state
// fixtures and the real supervisor channel. Local /proc ownership models a
// completed capture only; no selected native exec or IPC reset is qualified.
#include <darlingserver/exec-admission.hpp>
#include <darlingserver/exec-standard-descriptors.hpp>
#include <darlingserver/filesystem-process-state.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/supervisor-standard-observation.hpp>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <optional>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>

namespace DarlingServer {
class Process {
public:
	using ExecAttemptID = uint64_t;
	struct ExecStartup {
		std::optional<ExecAdmission> admission;
		std::shared_ptr<const Filesystem::ExecStandardDescriptors> standardDescriptors;
		uint32_t version = DSERVER_EXEC_STARTUP_CONTRACT_VERSION;
		uint32_t disposition = dserver_exec_startup_ordinary_restore;
	};
	struct PreparedExec {
		std::optional<dtape_exec_credential_plan_t> credentialPlan;
		std::shared_ptr<ExecStartup> startup;
		std::shared_ptr<Filesystem::ProcessState> session;
		std::shared_ptr<const SupervisorStandardObservation> admittedSupervisorStandards;
		std::shared_ptr<FD> admittedSupervisorLifetime;
		ExecAttemptID attempt = 3, imageSequence = 2;
	};
	std::shared_ptr<ReplacementImageMemoryCapture> _replacementImageMemoryCapture;
	std::shared_ptr<const RetainedImageMemory> _imageMemory;
	std::shared_ptr<FD> _pidfd;
	uint64_t identity = 17, _execImageSequence = 3;
	pid_t nativeProcess = getpid();
	uint64_t eternalID() const { return identity; }
	pid_t id() const { return nativeProcess; }
	int _selectedExecStartupStatusLocked(const PreparedExec& selected) const;
	int _selectedExecStandardObservationStatusLocked(const PreparedExec& selected) const;

	// Only binding data is supplied. The actual descriptor classifier is
	// tested by the filesystem fixture; this creates no native authority.
	static std::shared_ptr<Filesystem::ProcessState> session(uint64_t attachment) {
		auto result = std::make_shared<Filesystem::ProcessState>();
		result->attachment = attachment;
		return result;
	}
	static std::shared_ptr<const Filesystem::ExecStandardDescriptors> snapshot(
		const std::shared_ptr<Filesystem::ProcessState>& session, uint64_t process,
		uint64_t attachment, uint64_t image, uint64_t attempt) {
		auto result = std::make_shared<Filesystem::ExecStandardDescriptors>();
		result->_session = session;
		result->_process = process;
		result->_attachment = attachment;
		result->_image = image;
		result->_attempt = attempt;
		return result;
	}
};

// The phase controls do not run a native replacement. This fixture seeds the
// already-completed capture cache using a validated owner of this test's own
// address space. The real authenticated exchange alone constructs its receipt.
class RetainedImageMemoryFixture {
public:
	static std::shared_ptr<const RetainedImageMemory> image(uint64_t process, uint64_t sequence) {
		FD memory(open("/proc/self/mem", O_WRONLY | O_CLOEXEC));
		if (RetainedImageMemory::validateMemory(memory.fd())) std::abort();
		return std::shared_ptr<const RetainedImageMemory>(
			new RetainedImageMemory(std::move(memory), process, sequence));
	}
	static std::shared_ptr<ReplacementImageMemoryCapture> capture(FD channel, bool enabled,
		const SupervisorStandardObservation::Binding& binding,
		const std::shared_ptr<const RetainedImageMemory>& image) {
		auto result = std::shared_ptr<ReplacementImageMemoryCapture>(new ReplacementImageMemoryCapture(
			binding.nativeProcess, std::move(channel), {getpid(), getuid(), getgid()}, enabled));
		result->_processIdentity = binding.processIdentity;
		result->_attempted = true;
		result->_binding = {2, binding.nativeProcess, binding.processIdentity, binding.imageSequence};
		result->_image = image;
		return result;
	}
};
}

#include EXEC_ADMISSION_PROCESS_GATE

using namespace DarlingServer;
static unsigned checks = 0;
static void check(bool condition, const char* label) {
	++checks;
	if (!condition) { std::fprintf(stderr, "FAIL: %s\n", label); std::exit(1); }
}
static dtape_exec_credential_plan_t ordinaryPlan() {
	return {{501, 502, 503, 504, 505, 506}, 501, 502, 0755,
		dtape_exec_credential_policy_ordinary, true};
}

static void supervisorPhaseControls() {
	Process process;
	Process::PreparedExec selected;
	check(process._selectedExecStandardObservationStatusLocked(selected) == 0,
		"unconfigured ordinary completion keeps its existing behavior");
	const SupervisorStandardObservation::Binding binding{
		3, getpid(), process.eternalID(), process._execImageSequence, selected.attempt,
		dserver_exec_startup_admit, 0};
	process._imageMemory = RetainedImageMemoryFixture::image(binding.processIdentity, binding.imageSequence);
	process._pidfd = std::make_shared<FD>(static_cast<int>(syscall(SYS_pidfd_open, getpid(), 0)));
	check(process._pidfd->fd() >= 0, "phase fixture retains its actual native process lifetime");
	process._replacementImageMemoryCapture = RetainedImageMemoryFixture::capture(
		FD(), false, binding, process._imageMemory);
	check(process._selectedExecStandardObservationStatusLocked(selected) == 0,
		"memory-only capture does not acquire a standard-observation requirement");

	int sockets[2];
	check(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) == 0,
		"phase fixture uses an actual credential-bearing supervisor channel");
	process._replacementImageMemoryCapture = RetainedImageMemoryFixture::capture(
		FD(sockets[0]), true, binding, process._imageMemory);
	check(process._selectedExecStandardObservationStatusLocked(selected) == -EPROTO,
		"enabled completion cannot accept a missing supervisor receipt");
	bool exchanged = false;
	std::thread supervisor([peer = FD(sockets[1]), &exchanged] {
		std::array<uint8_t, SupervisorStandardObservation::requestSize> request{};
		if (recv(peer.fd(), request.data(), request.size(), 0) != static_cast<ssize_t>(request.size())) return;
		std::array<uint8_t, SupervisorStandardObservation::responseSize> response{};
		std::memcpy(response.data(), request.data(), request.size());
		// Three canonical closed rows exercise a valid ordinary observation.
		exchanged = send(peer.fd(), response.data(), response.size(), MSG_NOSIGNAL) ==
			static_cast<ssize_t>(response.size());
	});
	std::shared_ptr<const SupervisorStandardObservation> observed;
	const int status = process._replacementImageMemoryCapture->observeStandards(binding,
		process._imageMemory, process._pidfd->fd(), observed);
	supervisor.join();
	check(exchanged && !status && observed,
		"real bounded exchange creates the immutable exact-image receipt");
	selected.admittedSupervisorStandards = observed;
	check(process._selectedExecStandardObservationStatusLocked(selected) == -EPROTO,
		"receipt publication requires its retained lifetime owner");
	selected.admittedSupervisorStandards.reset();
	selected.admittedSupervisorLifetime = process._pidfd;
	check(process._selectedExecStandardObservationStatusLocked(selected) == -EPROTO,
		"lifetime publication alone cannot replace the receipt");
	selected.admittedSupervisorStandards = observed;
	check(process._selectedExecStandardObservationStatusLocked(selected) == 0,
		"completion accepts the exact configured receipt and lifetime pair");
	std::shared_ptr<const SupervisorStandardObservation> repeated;
	check(process._replacementImageMemoryCapture->observeStandards(binding, process._imageMemory,
		process._pidfd->fd(), repeated) == 0 && repeated == observed &&
		process._selectedExecStandardObservationStatusLocked(selected) == 0,
		"repeated admission retains the original receipt after its peer has closed");

	for (unsigned field = 0; field < 4; ++field) {
		if (field == 0) ++process.nativeProcess;
		else if (field == 1) ++process.identity;
		else if (field == 2) ++process._execImageSequence;
		else ++selected.attempt;
		check(process._selectedExecStandardObservationStatusLocked(selected) == -ESTALE,
			"accepted receipt cannot move between native process, Process, image or attempt");
		if (field == 0) --process.nativeProcess;
		else if (field == 1) --process.identity;
		else if (field == 2) --process._execImageSequence;
		else --selected.attempt;
	}
	auto capture = process._replacementImageMemoryCapture;
	process._replacementImageMemoryCapture = RetainedImageMemoryFixture::capture(
		FD(), true, binding, process._imageMemory);
	check(process._selectedExecStandardObservationStatusLocked(selected) == -ESTALE,
		"an equivalent numeric binding cannot substitute another capture capability");
	process._replacementImageMemoryCapture = RetainedImageMemoryFixture::capture(
		FD(), false, binding, process._imageMemory);
	check(process._selectedExecStandardObservationStatusLocked(selected) == -ESTALE,
		"a published receipt cannot downgrade to a memory-only capture capability");
	process._replacementImageMemoryCapture = capture;
	auto image = process._imageMemory;
	process._imageMemory = RetainedImageMemoryFixture::image(binding.processIdentity, binding.imageSequence);
	check(process._selectedExecStandardObservationStatusLocked(selected) == -ESTALE,
		"a second memory owner with identical numeric identity cannot replace the accepted owner");
	process._imageMemory = image;
	auto lifetime = process._pidfd;
	process._pidfd = std::make_shared<FD>(fcntl(lifetime->fd(), F_DUPFD_CLOEXEC, 3));
	check(process._pidfd->fd() >= 0 && process._selectedExecStandardObservationStatusLocked(selected) == -ESTALE,
		"a duplicate native lifetime descriptor is still a different phase owner");
	process._pidfd = lifetime;
	check(process._selectedExecStandardObservationStatusLocked(selected) == 0 &&
		selected.admittedSupervisorStandards == observed,
		"all refusals preserve the original accepted immutable receipt");

	std::weak_ptr<ReplacementImageMemoryCapture> weakCapture = capture;
	std::weak_ptr<const RetainedImageMemory> weakImage = image;
	process._replacementImageMemoryCapture.reset();
	process._imageMemory.reset();
	capture.reset(); image.reset(); repeated.reset(); observed.reset();
	check(!weakCapture.expired() && !weakImage.expired(),
		"the accepted receipt retains its exact capture and memory owners");
	selected.admittedSupervisorStandards.reset();
	selected.admittedSupervisorLifetime.reset();
	check(weakCapture.expired() && weakImage.expired(),
		"retiring the phase receipt releases its owners without a capture-cache cycle");
}

int main() {
	const auto plan = ordinaryPlan();
	auto admission = ExecAdmission::prepare(17, 3, plan);
	check(bool(admission), "ordinary admission preserves distinct IDs and existing taint");
	check(admission->observers() == ExecAdmission::Observers::PreserveExisting &&
		admission->standardDescriptors() == ExecAdmission::StandardDescriptors::PreserveExisting &&
		admission->status(17, 3, plan, dserver_exec_startup_ordinary_restore) == 0,
		"ordinary requirements do not claim observer or standard-slot reset");
	check(admission->status(18, 3, plan, admission->disposition()) == -ESTALE &&
		admission->status(17, 4, plan, admission->disposition()) == -ESTALE,
		"admission cannot move between Processes or attempts");
	check(admission->status(17, 3, plan, dserver_exec_startup_restricted) == -EPROTO,
		"reply disposition cannot substitute a restricted policy");
	uint32_t dtape_credentials_t::* const ids[] = {&dtape_credentials_t::real_uid,
		&dtape_credentials_t::effective_uid, &dtape_credentials_t::saved_uid,
		&dtape_credentials_t::real_gid, &dtape_credentials_t::effective_gid, &dtape_credentials_t::saved_gid};
	for (auto field : ids) {
		auto changed = plan;
		changed.before.*field ^= 1;
		check(admission->status(17, 3, changed, admission->disposition()) == -ESTALE,
			"each credential baseline member is fixed by admission");
	}
	for (unsigned field = 0; field < 5; ++field) {
		auto changed = plan;
		switch (field) {
			case 0: changed.before_tainted = false; break;
			case 1: ++changed.executable_uid; break;
			case 2: ++changed.executable_gid; break;
			case 3: changed.executable_mode ^= 0010; break;
			default: changed.policy = dtape_exec_credential_policy_trusted_set_id; break;
		}
		check(admission->status(17, 3, changed, admission->disposition()) == -ESTALE,
			"taint, metadata and policy cannot change after admission");
	}
	check(!ExecAdmission::prepare(0, 3, plan) && !ExecAdmission::prepare(17, 0, plan),
		"zero identity and attempt cannot create an admission");
	for (unsigned field = 0; field < 5; ++field) {
		auto invalid = plan;
		switch (field) {
			case 0: invalid.executable_uid = UINT32_MAX; break;
			case 1: invalid.executable_gid = UINT32_MAX; break;
			case 2: invalid.executable_mode |= 010000; break;
			case 3: invalid.executable_mode |= 04000; break;
			default: invalid.policy = static_cast<dtape_exec_credential_policy_t>(91); break;
		}
		check(!ExecAdmission::prepare(17, 3, invalid), "unsupported metadata or policy is not admitted");
	}
	auto restrictedPlan = plan;
	restrictedPlan.policy = dtape_exec_credential_policy_trusted_set_id;
	restrictedPlan.executable_mode |= 04000;
	auto restricted = ExecAdmission::prepare(17, 3, restrictedPlan);
	check(restricted && restricted->observers() == ExecAdmission::Observers::ResetBeforeCredentials &&
		restricted->standardDescriptors() == ExecAdmission::StandardDescriptors::AuthoritativeSlots &&
		restricted->status(17, 3, restrictedPlan, dserver_exec_startup_restricted) == -EOPNOTSUPP,
		"a trusted-policy plan names missing requirements without activating them");

	Process process;
	Process::PreparedExec selected;
	selected.session = Process::session(11);
	selected.credentialPlan = plan;
	check(process._selectedExecStartupStatusLocked(selected) == -EPROTO, "Bind must publish a startup owner");
	selected.startup = std::make_shared<Process::ExecStartup>();
	selected.startup->admission = admission;
	check(process._selectedExecStartupStatusLocked(selected) == -EPROTO, "admission needs its Bind snapshot");
	selected.startup->standardDescriptors = Process::snapshot(selected.session, 17, 11, 2, 3);
	check(process._selectedExecStartupStatusLocked(selected) == 0, "the exact ordinary phase owner is accepted");
	for (unsigned field = 0; field < 5; ++field) {
		selected.startup->standardDescriptors = Process::snapshot(field == 0 ? Process::session(11) : selected.session,
			field == 1 ? 18 : 17, field == 2 ? 12 : 11, field == 3 ? 3 : 2, field == 4 ? 4 : 3);
		check(process._selectedExecStartupStatusLocked(selected) == -ESTALE,
			"Bind snapshot must join session, Process, attachment, image and attempt");
	}
	selected.startup->standardDescriptors = Process::snapshot(selected.session, 17, 11, 2, 3);
	selected.startup->version = DSERVER_EXEC_STARTUP_CONTRACT_VERSION + 1;
	check(process._selectedExecStartupStatusLocked(selected) == -EPROTO, "contract mismatch stays closed");
	selected.startup->version = DSERVER_EXEC_STARTUP_CONTRACT_VERSION;
	selected.startup->admission.reset();
	check(process._selectedExecStartupStatusLocked(selected) == -EPROTO, "a snapshot cannot replace admission");
	selected.startup->admission = admission;
	selected.credentialPlan->before_tainted = false;
	check(process._selectedExecStartupStatusLocked(selected) == -ESTALE, "phase gate detects changed credential plan");
	selected.credentialPlan = restrictedPlan;
	selected.startup->admission = restricted;
	selected.startup->disposition = dserver_exec_startup_restricted;
	check(process._selectedExecStartupStatusLocked(selected) == -EOPNOTSUPP,
		"a matching standard snapshot does not satisfy restricted observer requirements");
	supervisorPhaseControls();
	std::printf("PASS exec_admission %u controls (no native execution or restricted qualification)\n", checks);
	return 0;
}
