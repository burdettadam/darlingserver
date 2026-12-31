// SPDX-License-Identifier: GPL-3.0-or-later
// Real admission policy and shared Process phase gate, with bounded owner-state
// fixtures and the real supervisor channel. Local /proc ownership models a
// completed capture only; no selected native exec or IPC reset is qualified.
#include <darlingserver/supervisor-channel.hpp>
#include <darlingserver/exec-publication.hpp>
#include <darlingserver/exec-supervisor.hpp>
#include <darlingserver/readable-object.hpp>
#include <darlingserver/exec-admission.hpp>
#include <darlingserver/exec-standard-descriptors.hpp>
#include <darlingserver/exec-standard-plan.hpp>
#include <darlingserver/filesystem-process-state.hpp>
#include <darlingserver/native-null.hpp>
#include <darlingserver/native-pipe.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/supervisor-standard-observation.hpp>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <optional>
#include <mutex>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <unistd.h>
#include <vector>

namespace DarlingServer {
struct AdmissionTask { bool protectedImage = false; };
static bool dtape_task_allows_external_observers(const AdmissionTask* task) {
	return task && !task->protectedImage;
}
class Process {
public:
	using NSID = pid_t;
	NSID _nspid = 1;
	AdmissionTask task;
	AdmissionTask* _dtapeTask = &task;
	using ExecAttemptID = uint64_t;
	struct ExecStartup {
		std::optional<ExecAdmission> admission;
		std::shared_ptr<const Filesystem::ExecStandardDescriptors> standardDescriptors;
		uint32_t version = DSERVER_EXEC_STARTUP_CONTRACT_VERSION;
		uint32_t disposition = dserver_exec_startup_ordinary_restore;
	};
	struct ExecStandardConfirmation {
		std::shared_ptr<const ExecStandardPlan> plan;
		std::shared_ptr<const Filesystem::ExecStandardDescriptors> standards;
		std::shared_ptr<const SupervisorStandardObservation> supervisor;
		std::shared_ptr<FD> lifetime;
	};
	std::vector<uint32_t> _groups;
	struct PreparedExec {
		struct { std::vector<uint32_t> supplementaryGroups; } credentials;
		std::optional<dtape_exec_credential_plan_t> credentialPlan;
		std::shared_ptr<const Filesystem::ReadableObject> image;
		std::shared_ptr<const Filesystem::ExecutableImage> executable;
		std::weak_ptr<const int> registeredImage;
		uint64_t signingGeneration = 0;
		std::shared_ptr<const ExecSupervisor> supervisor;
		std::optional<ExecAdmission> publishedAdmission;
		bool predecessorIPCRetired = false;
		std::shared_ptr<ExecStartup> startup;
		std::shared_ptr<Filesystem::ProcessState> session;
		std::shared_ptr<const SupervisorStandardObservation> admittedSupervisorStandards;
		std::shared_ptr<FD> admittedSupervisorLifetime;
		std::shared_ptr<const Filesystem::ExecStandardDescriptors> admittedStandardDescriptors;
		std::shared_ptr<const ExecStandardPlan> standardPlan;
		std::shared_ptr<const ExecStandardConfirmation> standardConfirmation;
		bool startupAdmitted = false;
		ExecAttemptID attempt = 3, imageSequence = 2;
	};
	std::shared_ptr<ReplacementImageMemoryCapture> _replacementImageMemoryCapture;
	std::shared_ptr<const RetainedImageMemory> _imageMemory;
	std::shared_ptr<FD> _pidfd;
	std::mutex _rwlock;
	std::weak_ptr<Process> _tracerProcess;
	std::shared_ptr<const ExecPublication> _execPublication;
	std::shared_ptr<PreparedExec> _pendingSelectedExec, _activeSelectedExec, _publishedExec;
	std::shared_ptr<const Filesystem::ReadableObject> _activeExecImage;
	std::shared_ptr<Filesystem::ProcessState> _developmentFilesystem;
	std::shared_ptr<FD> _execPidfd;
	uint64_t _activeExecAttempt = 3;
	static constexpr unsigned CS_VALID = 1, dserver_cs_status_valid = 1, dserver_code_signing_policy_enforce = 1;
	struct { unsigned status = 1, flags = 1, generation = 1, code_signing_policy = 1; } _csState;
	std::shared_ptr<const int> _csImage;
	bool _csMayRegister = false;
	bool _hasSelectedStartupFilesystemLocked() const { return bool(_developmentFilesystem); }
	bool _publicationAcceptedLocked() const;
	int _execPreparationStatusLocked(ExecAttemptID) const;
	int _execCompletionStatusLocked(ExecAttemptID) const;
	bool setTracerProcess(std::shared_ptr<Process>);
	uint64_t identity = 17, _execImageSequence = 3;
	pid_t nativeProcess = getpid();
	uint64_t eternalID() const { return identity; }
	pid_t id() const { return nativeProcess; }
	int _selectedExecStartupStatusLocked(const PreparedExec& selected) const;
	int _selectedExecStandardObservationStatusLocked(const PreparedExec& selected) const;
	int _selectedExecStandardPlanStatusLocked(const PreparedExec& selected, bool requireConfirmation) const;

	// Only binding data is supplied. The actual descriptor classifier is
	// tested by the filesystem fixture; this creates no native authority.
	static std::shared_ptr<Filesystem::ProcessState> session(uint64_t attachment) {
		auto result = std::make_shared<Filesystem::ProcessState>();
		result->attachment = attachment;
		return result;
	}
	static void setAttachment(const std::shared_ptr<Filesystem::ProcessState>& session, uint64_t attachment) {
		session->attachment = attachment;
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
	static std::shared_ptr<Filesystem::ExecStandardDescriptors> pipeSnapshot(
		const std::shared_ptr<Filesystem::ProcessState>& session, uint64_t process,
		uint64_t image, uint64_t attempt, const Filesystem::ExecStandardDescriptors::Observation& observed,
		const std::shared_ptr<NativePipe>& pipe) {
		auto result = std::make_shared<Filesystem::ExecStandardDescriptors>();
		result->_session = session;
		result->_process = process;
		result->_attachment = session->attachment;
		result->_image = image;
		result->_attempt = attempt;
		for (size_t index = 0; index < result->_slots.size(); ++index) {
			auto& slot = result->_slots[index];
			slot.native = observed.slots[index];
			if (!slot.native.open) continue;
			if (!pipe->matches(slot.native.device, slot.native.inode)) std::abort();
			slot.kind = Filesystem::ExecStandardDescriptors::Kind::NativePipe;
			slot.nativePipe = pipe;
			slot.access = (slot.native.statusFlags & O_ACCMODE) == O_RDONLY ?
				NativePipe::readAccess : NativePipe::writeAccess;
			slot.serial = index + 1;
		}
		return result;
	}
	static void changeSlot(Filesystem::ExecStandardDescriptors& snapshot, size_t index,
		Filesystem::ExecStandardDescriptors::Kind kind, uint32_t flags) {
		snapshot._slots[index].kind = kind;
		snapshot._slots[index].native.descriptorFlags = flags;
	}
	static std::shared_ptr<const ExecStandardPlan> preservePlan(
		std::shared_ptr<const Filesystem::ExecStandardDescriptors> standards,
		std::shared_ptr<const SupervisorStandardObservation> supervisor, std::shared_ptr<FD> lifetime,
		std::array<FD, 3> sources) {
		std::shared_ptr<const ExecStandardPlan> result;
		if (ExecStandardPlan::prepare(ExecStandardPlan::Mode::PreserveExisting, std::move(standards),
			std::move(supervisor), std::move(lifetime), nullptr, std::move(sources), result)) std::abort();
		return result;
	}
	static int preparePlan(ExecStandardPlan::Mode mode,
		std::shared_ptr<const Filesystem::ExecStandardDescriptors> standards,
		std::shared_ptr<const SupervisorStandardObservation> supervisor, std::shared_ptr<FD> lifetime,
		std::shared_ptr<const NativeNull> nullDevice, std::array<FD, 3> sources,
		std::shared_ptr<const ExecStandardPlan>& output) {
		return ExecStandardPlan::prepare(mode, standards, std::move(supervisor),
			std::move(lifetime), std::move(nullDevice), std::move(sources), output, standards.get());
	}
	// Alias construction alone, with no matching supervisor table.
	static int inspectSources(const ExecStandardPlan& plan, std::array<FD, 3>& output) {
		return plan.duplicateSources(output);
	}
	static void nullSlot(Filesystem::ExecStandardDescriptors& snapshot, size_t index,
		const Filesystem::ExecStandardDescriptors::NativeObservation& observed,
		const std::shared_ptr<const NativeNull>& owner) {
		auto& slot = snapshot._slots[index];
		slot = {};
		slot.native = observed;
		slot.kind = Filesystem::ExecStandardDescriptors::Kind::NativeNull;
		slot.nativeNull = owner;
		slot.access = NativePipe::readAccess | NativePipe::writeAccess;
	}
};

class NativeNullFixture {
public:
	static int capture(std::shared_ptr<const NativeNull>& output) { return NativeNull::capture(output); }
};

// The phase controls do not run a native replacement. This fixture seeds the
// already-completed capture cache using a validated owner of this test's own
// address space. The real authenticated exchange alone constructs its receipt.
class RetainedImageMemoryFixture {
public:
	static bool interruptedCapture(int channel, pid_t supervisor, int lifetime, uint32_t format) {
		const RetainedImageMemory::CaptureBinding binding{format, getpid(), 17, format == 1 ? 0u : 1u};
		const auto deadline = NativeWorkContext::Clock::now() + std::chrono::seconds(2);
		std::shared_ptr<const RetainedImageMemory> output;
		bool started = false;
		auto result = RetainedImageMemory::exchangeCaptureOnChannel(
			NativeWorkContext{}.withDeadline(deadline), channel, {supervisor, getuid(), getgid()},
			binding, lifetime, output, started);
		return started && result.error == -EPIPE && result.stop == NativeWorkStop::None && !output;
	}

	static std::shared_ptr<const RetainedImageMemory> image(uint64_t process, uint64_t sequence,
		FD peer = FD(syscall(SYS_pidfd_open, getpid(), 0))) {
		FD memory(open("/proc/self/mem", O_WRONLY | O_CLOEXEC));
		if (RetainedImageMemory::validateMemory(memory.fd())) std::abort();
		return std::shared_ptr<const RetainedImageMemory>(
			new RetainedImageMemory(std::move(memory), std::move(peer), process, sequence));
	}
	static std::shared_ptr<ReplacementImageMemoryCapture> capture(FD channel, bool enabled,
		const SupervisorStandardObservation::Binding& binding,
		const std::shared_ptr<const RetainedImageMemory>& image, bool disposition = false,
		pid_t supervisor = getpid()) {
		auto result = std::shared_ptr<ReplacementImageMemoryCapture>(new ReplacementImageMemoryCapture(
			binding.nativeProcess, std::move(channel), {supervisor, getuid(), getgid()}, enabled, disposition));
		result->_processIdentity = binding.processIdentity;
		result->_capture.binding = SupervisorCaptureBinding{2, binding.nativeProcess, binding.processIdentity, binding.imageSequence};
		result->_capture.image = image;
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

static void supervisorPairControls() {
	int a[2], b[2], c[2];
	for (int* pair : {a, b, c})
		check(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0, "create supervisor pair");
	FD initial(a[0]), replacement(b[0]), parent(c[0]), left(a[1]), right(b[1]), original(c[1]);
	FD alias(dup(initial.fd()));
	check(alias.fd() >= 0, "duplicate initial channel");
	const struct ucred self{getpid(), getuid(), getgid()};
	auto prepare = [&](int second, int prior) {
		return SupervisorTransport::prepareChannelPair(initial.fd(), second, self, prior);
	};
	check(prepare(alias.fd(), -1) == -EINVAL && prepare(replacement.fd(), alias.fd()) == -EINVAL,
		"startup and fork reject socket aliases even with different descriptor numbers");
	check(SupervisorTransport::prepareChannelPair(initial.fd(), replacement.fd(),
		{getpid() + 1, getuid(), getgid()}) == -EPERM, "reject wrong supervisor before channel publication");
	check(prepare(replacement.fd(), -1) == 0 && prepare(replacement.fd(), parent.fd()) == 0,
		"distinct startup and fork channels share one live supervisor");
	int enabled = -1;
	socklen_t size = sizeof(enabled);
	check(!getsockopt(parent.fd(), SOL_SOCKET, SO_PASSCRED, &enabled, &size) && !enabled,
		"pair preparation leaves the existing parent endpoint unchanged");
}

// The supervisor creates its own socketpair and passes both ends. Keep the
// extra end open to ensure only the peer pidfd reports supervisor death.
static void supervisorExit(bool beforeReply, uint32_t captureFormat = 0) {
	int transfer[2];
	check(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, transfer) == 0, "create handoff pair");
	FD server(transfer[0]), child(transfer[1]);
	int pair[2];
	char marker = 'S';
	struct iovec bytes{&marker, 1};
	alignas(struct cmsghdr) unsigned char control[CMSG_SPACE(sizeof(pair))]{};
	struct msghdr packet{};
	packet.msg_iov = &bytes; packet.msg_iovlen = 1;
	packet.msg_control = control; packet.msg_controllen = sizeof(control);
	const pid_t supervisor = fork();
	check(supervisor >= 0, "fork a separate capture or observation supervisor");
	if (!supervisor) {
		close(server.fd());
		if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) _exit(1);
		auto header = CMSG_FIRSTHDR(&packet);
		header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
		header->cmsg_len = CMSG_LEN(sizeof(pair));
		std::memcpy(CMSG_DATA(header), pair, sizeof(pair));
		if (sendmsg(child.fd(), &packet, MSG_NOSIGNAL) != 1) _exit(2);
		close(pair[0]);
		std::array<uint8_t, SupervisorStandardObservation::responseSize> response{};
		const auto size = captureFormat ? sizeof(RetainedImageMemory::CaptureBinding) : SupervisorStandardObservation::requestSize;
		if (recv(pair[1], response.data(), size, 0) != static_cast<ssize_t>(size)) _exit(3);
		if (beforeReply) _exit(0);
		if (send(pair[1], response.data(), response.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(response.size()))
			_exit(4);
		_exit(read(child.fd(), &marker, 1) == 1 ? 0 : 5);
	}
	child = FD();
	check(recvmsg(server.fd(), &packet, MSG_CMSG_CLOEXEC) == 1 && marker == 'S' &&
		!(packet.msg_flags & (MSG_TRUNC | MSG_CTRUNC)), "receive child-created channel");
	auto header = CMSG_FIRSTHDR(&packet);
	check(header && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS &&
		header->cmsg_len == CMSG_LEN(sizeof(pair)), "receive both socket references");
	std::memcpy(pair, CMSG_DATA(header), sizeof(pair));
	FD extraPeer(pair[1]);
	Process process;
	Process::PreparedExec selected;
	const SupervisorStandardObservation::Binding binding{
		3, getpid(), process.eternalID(), process._execImageSequence, selected.attempt, dserver_exec_startup_admit, 0};
	process._pidfd = std::make_shared<FD>(static_cast<int>(syscall(SYS_pidfd_open, getpid(), 0)));
	check(process._pidfd->fd() >= 0, "independent live guest pidfd");
	if (captureFormat) {
		FD channel(pair[0]), peer;
		check(!SupervisorTransport::pinChannelPeer(channel.fd(), peer), "pin memory supervisor");
		process._imageMemory = RetainedImageMemoryFixture::image(
			binding.processIdentity, binding.imageSequence, std::move(peer));
		process._replacementImageMemoryCapture = RetainedImageMemoryFixture::capture(
			FD(), false, binding, process._imageMemory, false, supervisor);
		check(!process._selectedExecStandardObservationStatusLocked(selected),
			"memory-only admission accepts a live supervisor and child");
		const bool interrupted = RetainedImageMemoryFixture::interruptedCapture(
			channel.fd(), supervisor, process._pidfd->fd(), captureFormat);
		int status;
		check(waitpid(supervisor, &status, 0) == supervisor && WIFEXITED(status) && !WEXITSTATUS(status),
			"capture supervisor received the request before exiting");
		check(interrupted, "capture stops on peer death despite a retained socket alias");
		check(process._selectedExecStandardObservationStatusLocked(selected) == -ESTALE,
			"memory-only credential validation rejects a dead supervisor with a live guest");
		check(SupervisorTransport::prepareChannelPair(channel.fd(), extraPeer.fd(),
			{supervisor, getuid(), getgid()}) < 0, "refuse stale supervisor during channel pairing");
		return;
	}
	process._imageMemory = RetainedImageMemoryFixture::image(binding.processIdentity, binding.imageSequence);
	auto capture = RetainedImageMemoryFixture::capture(FD(pair[0]), true, binding, process._imageMemory, false, supervisor);
	process._replacementImageMemoryCapture = capture;
	selected.admittedSupervisorLifetime = process._pidfd;
	auto& observed = selected.admittedSupervisorStandards;
	const int result = capture->observeStandards(binding, process._imageMemory, process._pidfd->fd(), observed);
	if (beforeReply) {
		check(result == -EPIPE && !observed, "supervisor exit interrupts a pending reply despite the open peer");
	} else {
		check(!result && observed && !process._selectedExecStandardObservationStatusLocked(selected),
			"live supervisor authenticates one receipt");
		check(send(server.fd(), &marker, 1, MSG_NOSIGNAL) == 1, "let the supervisor exit after admission");
	}
	int status;
	check(waitpid(supervisor, &status, 0) == supervisor && WIFEXITED(status) && !WEXITSTATUS(status),
		"reap original supervisor");
	if (!beforeReply) {
		std::shared_ptr<const SupervisorStandardObservation> repeated;
		check(process._selectedExecStandardObservationStatusLocked(selected) == -ESTALE &&
			capture->observeStandards(binding, process._imageMemory, process._pidfd->fd(), repeated) == -ESTALE &&
			!repeated, "expired supervisor invalidates both completion and the cached phase");
	}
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
	auto savedLifetime = std::move(process._pidfd);
	check(process._selectedExecStandardPlanStatusLocked(selected, true) == -ESRCH,
		"memory-only completion cannot publish without a native lifetime");
	process._pidfd = std::move(savedLifetime);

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

	// The native child can exit before the monitor publishes _dead.
	// Exercise the supported legacy lifetime pipe without consuming any bytes.
	int events[2];
	check(pipe2(events, O_CLOEXEC) == 0, "prepare independent child lifetime notification");
	FD notifier(events[1]);
	process._pidfd = selected.admittedSupervisorLifetime = std::make_shared<FD>(events[0]);
	check(process._selectedExecStandardObservationStatusLocked(selected) == 0,
		"child lifetime remains quiet before retirement");
	char marker = 'x';
	check(write(notifier.fd(), &marker, 1) == 1 &&
		process._selectedExecStandardObservationStatusLocked(selected) == -ESRCH,
		"child retirement blocks completion while the supervisor remains live");
	char received = 0;
	check(read(events[0], &received, 1) == 1 && received == marker,
		"completion leaves the child notification to its monitor");
	notifier = FD();
	check(process._selectedExecStandardObservationStatusLocked(selected) == -ESRCH,
		"child lifetime hangup blocks completion");
	check(process._selectedExecStandardPlanStatusLocked(selected, true) == -ESRCH,
		"observation-only completion cannot skip child retirement");
	process._pidfd = selected.admittedSupervisorLifetime = lifetime;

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

// The builder owns real native resources; classification below still uses the
// existing Process model. This does not install native standard slots, establish
// descriptor-table quiescence, or admit a restricted startup transaction.
static void repairDispositionControls(Process& process, const Process::PreparedExec& selected,
	const Filesystem::ExecStandardDescriptors::Observation& admitted,
	const std::shared_ptr<NativePipe>& pipe, const FD& reader, const FD& writer) {
	using Mode = ExecStandardPlan::Mode;
	auto sources = [&] {
		std::array<FD, 3> result;
		result[0] = FD(fcntl(reader.fd(), F_DUPFD_CLOEXEC, 3));
		result[1] = FD(fcntl(writer.fd(), F_DUPFD_CLOEXEC, 3));
		if (result[0].fd() < 3 || result[1].fd() < 3) std::abort();
		return result;
	};
	std::shared_ptr<const NativeNull> nullDevice;
	check(NativeNullFixture::capture(nullDevice) == 0 && bool(nullDevice),
		"repair preparation uses an actual privately captured native null owner");
	std::weak_ptr<const NativeNull> weakNull = nullDevice;
	const int readerFlags = fcntl(reader.fd(), F_GETFL), writerFlags = fcntl(writer.fd(), F_GETFL);
	std::shared_ptr<const ExecStandardPlan> repair;
	check(Process::preparePlan(Mode::RepairClosed, selected.admittedStandardDescriptors,
		selected.admittedSupervisorStandards, process._pidfd, nullDevice, sources(), repair) == 0 &&
		repair && repair->status() == 0 && repair->mode() == Mode::RepairClosed &&
		repair->repairMask() == 4 && repair->openMask() == 7 &&
		repair->matches(selected.admittedStandardDescriptors, selected.admittedSupervisorStandards, process._pidfd),
		"repair owns the exact phase inputs and fills only the originally closed slot");
	check(selected.standardPlan->mode() == Mode::PreserveExisting && selected.standardPlan->repairMask() == 0 &&
		selected.standardPlan->openMask() == 3 && fcntl(reader.fd(), F_GETFL) == readerFlags &&
		fcntl(writer.fd(), F_GETFL) == writerFlags,
		"repair preparation preserves the ordinary plan and existing pipe status flags");
	std::array<FD, 3> reply;
	auto bound = Process::pipeSnapshot(selected.session, process.eternalID(),
		selected.imageSequence, selected.attempt, admitted, pipe);
	auto missing = admitted;
	missing.slots[0] = {};
	auto absent = Process::pipeSnapshot(selected.session, process.eternalID(),
		selected.imageSequence, selected.attempt, missing, pipe);
	check(repair->duplicate(reply) == -EPERM &&
		repair->issueRepair(*absent, nullDevice, reply) == -ESTALE &&
		repair->issueRepair(*selected.admittedStandardDescriptors, nullDevice, reply) == -ESTALE &&
		!reply[0] && !reply[1] && !reply[2], "issuance requires the matching predecessor table");
	{
		auto outgoing = admitted;
		outgoing.slots[2] = outgoing.slots[1];
		auto predecessor = Process::pipeSnapshot(selected.session, process.eternalID(),
			selected.imageSequence, selected.attempt, outgoing, pipe);
		std::array<FD, 3> restored;
		check(repair->issueRepair(*predecessor, nullDevice, restored) == -ESTALE,
			"missing inherited writer cannot be silently replaced");
		Process::changeSlot(*predecessor, 2, Filesystem::ExecStandardDescriptors::Kind::NativePipe,
			DSERVER_EXEC_STANDARD_CLOEXEC);
		check(!repair->issueRepair(*predecessor, nullDevice, restored) && !repair->verifyAliases(restored),
			"close-on-exec removes only the marked writer before null repair");
	}
	check(repair->issueRepair(*bound, nullDevice, reply) == 0 && reply[0].fd() >= 3 && reply[1].fd() >= 3 && reply[2].fd() >= 3 &&
		(fcntl(reply[0].fd(), F_GETFD) & FD_CLOEXEC) && (fcntl(reply[1].fd(), F_GETFD) & FD_CLOEXEC) &&
		(fcntl(reply[2].fd(), F_GETFD) & FD_CLOEXEC),
		"repair replies keep every owned alias private and close-on-exec");
	check(repair->verifyAliases(reply) == 0, "kernel confirms exact open descriptions across duplication");
	{
		using Phase = ExecStandardPlan::AliasPhase;
		auto sample = [](const std::array<FD, 3>& slots) {
			NativeStandardSnapshot result;
			for (size_t i = 0; i < slots.size(); ++i) {
				if (slots[i].fd() < 0) continue;
				if (result.record(i, FD(fcntl(slots[i].fd(), F_DUPFD_CLOEXEC, 3)))) std::abort();
			}
			return result;
		};
		{
			NativeStandardSnapshot detached;
			FD origin;
			if (nullDevice->duplicate(origin)) std::abort();
			for (size_t i = 0; i < detached.slots.size(); ++i)
				if (detached.record(i, FD(fcntl(origin.fd(), F_DUPFD_CLOEXEC, 3)))) std::abort();
			check(!nullDevice->verifyDetached(detached), "detached stdio shares one canonical null description");
			auto later = sample(detached.slots);
			check(!detached.compare(later), "retained launch aliases match an independent sample");
			later.descriptorFlags[1] = DSERVER_EXEC_STANDARD_CLOEXEC;
			check(nullDevice->verifyDetached(later) == -ESTALE, "detached slots cannot retain close-on-exec");
			later.descriptorFlags[1] = 0;
			FD reopened;
			if (nullDevice->duplicate(reopened)) std::abort();
			later.slots[2] = std::move(reopened);
			check(nullDevice->verifyDetached(later) == -ESTALE && detached.compare(later) == -ESTALE,
				"an independent open of the pinned null node breaks the launch alias set");
			if (fcntl(origin.fd(), F_SETFL, O_NONBLOCK)) std::abort();
			check(nullDevice->verifyDetached(detached) == -ESTALE && nullDevice->verifyDetached(sample(detached.slots)) == -ESTALE,
				"changed live flags and a noncanonical initial sample both fail");
		}
		auto inherited = sample(sources()), installed = sample(reply);
		check(!repair->verifyHandoff(inherited, installed) &&
			repair->verifyHandoff(inherited, inherited) == -ESTALE &&
			repair->verifyHandoff(installed, installed) == -ESTALE,
			"supervisor binds inherited and issued open descriptions in distinct phases");
		installed.descriptorFlags[2] = DSERVER_EXEC_STANDARD_CLOEXEC;
		check(repair->verifyHandoff(inherited, installed) == -ESTALE,
			"the final sample rejects close-on-exec on a repaired slot");
		installed.descriptorFlags[2] = 0;
		inherited.descriptorFlags[1] = DSERVER_EXEC_STANDARD_CLOEXEC;
		check(repair->verifyHandoff(inherited, installed) == -ESTALE,
			"the original slot flags must agree with the admitted description");
		inherited.descriptorFlags[1] = 0;
		FD foreignReader, foreignWriter;
		auto foreignPipe = NativePipe::create(foreignReader, foreignWriter);
		auto substituted = sample(inherited.slots);
		substituted.slots[1] = std::move(foreignWriter);
		check(foreignPipe && fcntl(substituted.slots[1].fd(), F_GETFL) == inherited.flags[1] &&
			repair->verifyHandoff(substituted, installed) == -ESTALE,
			"matching writer flags cannot substitute an unrelated inherited open description");
		check(repair->verifyAliases(reply, static_cast<Phase>(99)) == -EINVAL,
			"unknown verification phase cannot select an issued alias set");
		const int issuedFlags = installed.flags[1];
		check(!fcntl(writer.fd(), F_SETFL, writerFlags ^ O_NONBLOCK) &&
			fcntl(reply[1].fd(), F_GETFL) == issuedFlags && !repair->verifyHandoff(inherited, installed),
			"inherited writer mutations cannot change the installed status flags");
		std::array<FD, 3> refused;
		check(repair->verifyAliases(inherited.slots, Phase::AdmitReplay) == -ESTALE &&
			repair->issueRepair(*bound, nullDevice, refused) == -ESTALE && !refused[0] && !refused[1] && !refused[2],
			"Admit replay and issue reject inherited flag drift and publish no rights");
		auto changedOriginal = sample(inherited.slots);
		check(!fcntl(writer.fd(), F_SETFL, writerFlags) &&
			repair->verifyHandoff(changedOriginal, installed) == -ESTALE,
			"restored live flags cannot overwrite a conflicting original sample");
		check(!fcntl(reply[1].fd(), F_SETFL, issuedFlags ^ O_NONBLOCK) &&
			repair->verifyAliases(inherited.slots, Phase::AdmitReplay) == -ESTALE &&
			repair->issueRepair(*bound, nullDevice, refused) == -ESTALE && !refused[0] && !refused[1] && !refused[2] &&
			repair->verifyHandoff(inherited, installed) == -ESTALE,
			"both phase checks reject changed private writer flags with unchanged inherited flags");
		auto changedInstalled = sample(reply);
		check(!fcntl(reply[1].fd(), F_SETFL, issuedFlags) &&
			repair->verifyHandoff(inherited, changedInstalled) == -ESTALE &&
			!repair->verifyHandoff(inherited, sample(reply)),
			"Confirm rejects a stale installed sample even after the live flags recover");
		char transferred = 0;
		check(write(writer.fd(), "A", 1) == 1 && read(reply[0].fd(), &transferred, 1) == 1 &&
			transferred == 'A' && write(reply[1].fd(), "B", 1) == 1 &&
			read(reader.fd(), &transferred, 1) == 1 && transferred == 'B',
			"isolated endpoints still carry the inherited pipe stream in both directions");
		check(repair->verifyAliases(reply, Phase::AdmitReplay) == -ESTALE,
			"Admit replay refuses a prematurely installed repair");
		FD original = std::move(reply[2]);
		check(repair->verifyAliases(sources(), Phase::AdmitReplay) == 0,
			"Admit replay retains the original closed slot");
		check(repair->verifyAliases(reply) == -ESTALE, "missing repaired descriptor refuses confirmation");
		reply[2] = FD(open("/dev/null", O_RDWR | O_CLOEXEC));
		check(reply[2].fd() >= 0 && repair->verifyAliases(reply) == -ESTALE &&
			repair->verifyHandoff(inherited, sample(reply)) == -ESTALE,
			"separate open of the same null device cannot confirm an admitted alias");
		reply[2] = std::move(original);
	}
	{
		auto linked = sources();
		linked[2] = FD(fcntl(writer.fd(), F_DUPFD_CLOEXEC, 3));
		auto shared = admitted;
		shared.slots[2] = shared.slots[1];
		auto snapshot = Process::pipeSnapshot(selected.session, process.eternalID(),
			process._execImageSequence, selected.attempt, shared, pipe);
		std::shared_ptr<const ExecStandardPlan> issued;
		std::array<FD, 3> slots;
		check(Process::preparePlan(Mode::RepairClosed, snapshot, selected.admittedSupervisorStandards,
			process._pidfd, nullDevice, std::move(linked), issued) == 0 &&
			issued->issueRepair(*bound, nullDevice, slots) == -ESTALE &&
			Process::inspectSources(*issued, slots) == 0 &&
			dserver_native_standard_verify_alias(slots[1].fd(), slots[2].fd()) == 0 &&
			dserver_native_standard_verify_alias(slots[1].fd(), writer.fd()) == -ESTALE,
			"stdout and stderr share a private description when redirected together");
	}
	char byte = 'n';
	struct stat metadata{};
	check(read(reply[2].fd(), &byte, 1) == 0 && write(reply[2].fd(), &byte, 1) == 1 &&
		fstat(reply[2].fd(), &metadata) == 0 && nullDevice->matches(metadata.st_dev, metadata.st_ino,
			metadata.st_mode, metadata.st_rdev, fcntl(reply[2].fd(), F_GETFL)),
		"the repaired alias reads EOF and discards writes on the captured null node");
	check(fcntl(reply[1].fd(), F_SETFL, writerFlags ^ O_NONBLOCK) == 0 &&
		repair->verifyAliases(reply) == -ESTALE && fcntl(reply[1].fd(), F_SETFL, writerFlags) == 0 &&
		repair->verifyAliases(reply) == 0, "shared open description flag drift refuses confirmation");
	check(fcntl(reply[1].fd(), F_SETFL, writerFlags | O_NONBLOCK) == 0 &&
		fcntl(writer.fd(), F_GETFL) == writerFlags && fcntl(reader.fd(), F_GETFL) == readerFlags &&
		fcntl(reply[1].fd(), F_SETFL, writerFlags) == 0,
		"restricted writer flags cannot affect inherited aliases");
	Filesystem::ExecStandardDescriptors::Observation observed;
	check(Filesystem::ExecStandardDescriptors::observe(reply, {}, observed) == 0,
		"the repaired reply is independently inspected through real fstat and flag queries");
	auto confirmed = admitted;
	confirmed.slots[0] = observed.slots[0];
	confirmed.slots[1] = observed.slots[1];
	auto confirmation = Process::pipeSnapshot(selected.session, process.eternalID(),
		process._execImageSequence, selected.attempt, confirmed, pipe);
	Process::nullSlot(*confirmation, 2, observed.slots[2], nullDevice);
	check(repair->matchesConfirmedSlots(*confirmation),
		"matching repaired metadata and exact null owner satisfy the pure slot comparison");
	std::shared_ptr<const NativeNull> anotherNull;
	check(NativeNullFixture::capture(anotherNull) == 0,
		"the owner-substitution control captures a second real null resource");
	check(!repair->authorityStatus(true, nullDevice) && repair->authorityStatus(true, anotherNull) == -ESTALE &&
		repair->authorityStatus(true, {}) == -ESTALE && repair->authorityStatus(false, nullDevice) == -EPERM,
		"restricted repair requires the original startup null authority through completion");
	Process::nullSlot(*confirmation, 2, observed.slots[2], anotherNull);
	check(!repair->matchesConfirmedSlots(*confirmation),
		"the same native null node cannot substitute a different issued owner");
	auto changed = observed.slots[2];
	changed.statusFlags ^= O_NONBLOCK;
	Process::nullSlot(*confirmation, 2, changed, nullDevice);
	check(!repair->matchesConfirmedSlots(*confirmation), "repaired status flags must match the prepared source");
	changed = observed.slots[2];
	changed.descriptorFlags = DSERVER_EXEC_STANDARD_CLOEXEC;
	Process::nullSlot(*confirmation, 2, changed, nullDevice);
	check(!repair->matchesConfirmedSlots(*confirmation), "a repaired guest alias cannot retain close-on-exec");
	Process::nullSlot(*confirmation, 2, observed.slots[2], nullDevice);
	Process::changeSlot(*confirmation, 0, Filesystem::ExecStandardDescriptors::Kind::UnsupportedNative, 0);
	check(!repair->matchesConfirmedSlots(*confirmation), "repair cannot replace the provenance of an existing open slot");
	confirmation.reset();
	anotherNull.reset();

	for (unsigned variant = 0; variant < 4; ++variant) {
		auto transferred = sources();
		const int first = transferred[0].fd(), second = transferred[1].fd();
		std::shared_ptr<const ExecStandardPlan> output = variant == 3 ? repair : nullptr;
		const auto original = output;
		const Mode mode = variant == 0 ? Mode::PreserveExisting :
			(variant == 2 ? static_cast<Mode>(99) : Mode::RepairClosed);
		const int expected = variant == 1 ? -EPROTO : (variant == 3 ? -EBUSY : -EINVAL);
		check(Process::preparePlan(mode, selected.admittedStandardDescriptors, selected.admittedSupervisorStandards,
			process._pidfd, variant == 1 ? nullptr : nullDevice, std::move(transferred), output) == expected &&
			output == original && fcntl(first, F_GETFD) == -1 && errno == EBADF &&
			fcntl(second, F_GETFD) == -1 && errno == EBADF,
			"invalid mode/owner or occupied output refuses atomically and retires transferred sources");
	}

	std::array<FD, 3> closed;
	Filesystem::ExecStandardDescriptors::Observation closedObserved;
	check(Filesystem::ExecStandardDescriptors::observe(closed, {}, closedObserved) == 0,
		"partial-repair control observes three absent source descriptors");
	auto closedSnapshot = Process::pipeSnapshot(selected.session, process.eternalID(),
		process._execImageSequence, selected.attempt, closedObserved, pipe);
	// Bound descriptor pressure to this single-threaded fixture after the native
	// supervisor has joined. One free slot permits the first duplicate only.
	// The partial-prepare control borrows that receipt as component scaffolding;
	// it does not claim the closed snapshot passed a selected exec phase.
	struct rlimit originalLimit{};
	check(getrlimit(RLIMIT_NOFILE, &originalLimit) == 0, "partial-duplicate control reads its native descriptor limit");
	auto limited = originalLimit;
	if (limited.rlim_cur > 64) limited.rlim_cur = 64;
	check(setrlimit(RLIMIT_NOFILE, &limited) == 0, "partial-duplicate control bounds only its own descriptor table");
	std::array<FD, 64> fillers;
	size_t filled = 0;
	for (; filled < fillers.size(); ++filled) {
		const int descriptor = fcntl(reader.fd(), F_DUPFD_CLOEXEC, 3);
		if (descriptor < 0) break;
		fillers[filled] = FD(descriptor);
	}
	check(filled > 0 && filled < fillers.size() && errno == EMFILE,
		"partial-duplicate control reaches actual bounded descriptor exhaustion");
	const int available = fillers[--filled].fd();
	fillers[filled] = FD();
	std::array<FD, 3> failedReply;
	const int duplicateError = repair->issueRepair(*bound, nullDevice, failedReply);
	const bool duplicateRetired = fcntl(available, F_GETFD) == -1 && errno == EBADF;
	std::shared_ptr<const ExecStandardPlan> failedPlan;
	const int prepareError = Process::preparePlan(Mode::RepairClosed, closedSnapshot,
		selected.admittedSupervisorStandards, process._pidfd, nullDevice, {}, failedPlan);
	const bool prepareRetired = fcntl(available, F_GETFD) == -1 && errno == EBADF;
	for (auto& filler : fillers) filler = FD();
	check(setrlimit(RLIMIT_NOFILE, &originalLimit) == 0 && duplicateError == -EMFILE && duplicateRetired &&
		failedReply[0].fd() == -1 && failedReply[1].fd() == -1 && failedReply[2].fd() == -1,
		"a later real duplication failure retires partial aliases and leaves every output empty");
	FD nullProbe;
	check(prepareError == -EMFILE && prepareRetired && !failedPlan &&
		nullDevice->duplicate(nullProbe) == 0 && read(nullProbe.fd(), &byte, 1) == 0,
		"a later repair failure retires partial null aliases without replacing output or consuming its owner");
	nullDevice.reset();
	check(!weakNull.expired(), "the repair plan retains its exact null owner after caller references retire");
	repair.reset();
	check(weakNull.expired() && read(reply[2].fd(), &byte, 1) == 0 && write(reply[2].fd(), &byte, 1) == 1,
		"plan retirement releases the null owner while already-issued reply aliases remain valid");
}

static void standardDispositionControls() {
	const auto ordinary = dserver_exec_startup_ordinary_restore;
	const auto restricted = dserver_exec_startup_restricted;
	check(dserver_exec_bind_matches_checkout(0, false, ordinary) &&
		dserver_exec_bind_matches_checkout(0, true, ordinary) &&
		dserver_exec_bind_matches_checkout(DSERVER_EXEC_CHECKOUT_PROTECT, false, restricted),
		"Bind matches ordinary checkout or protected direct exec");
	check(!dserver_exec_bind_matches_checkout(0, false, restricted) &&
		!dserver_exec_bind_matches_checkout(DSERVER_EXEC_CHECKOUT_PROTECT, true, restricted) &&
		!dserver_exec_bind_matches_checkout(DSERVER_EXEC_CHECKOUT_PROTECT, false, ordinary) &&
		!dserver_exec_bind_matches_checkout(-1, false, restricted) &&
		!dserver_exec_bind_matches_checkout(2, false, restricted) &&
		!dserver_exec_bind_matches_checkout(0, false, UINT32_MAX),
		"Bind refuses mismatched, spawned protected, failed and unknown checkouts");
	for (uint32_t mask = 0; mask < 8; ++mask) {
		check(dserver_exec_standard_plan_valid(dserver_exec_startup_restricted,
			dserver_exec_standard_plan_repair, mask, 7) &&
			!dserver_exec_standard_plan_valid(dserver_exec_startup_restricted,
				dserver_exec_standard_plan_preserve, mask, mask) &&
			!dserver_exec_standard_plan_valid(dserver_exec_startup_ordinary_restore,
				dserver_exec_standard_plan_repair, mask, 7) &&
			dserver_exec_standard_plan_valid(dserver_exec_startup_ordinary_restore,
				dserver_exec_standard_plan_preserve, mask, mask),
			"each original slot mask has a distinct preservation and repair contract");
	}
	Process process;
	Process::PreparedExec selected;
	selected.session = Process::session(12);
	check(process._selectedExecStandardPlanStatusLocked(selected, true) == 0,
		"unconfigured completion does not gain a standard disposition requirement");
	selected.credentialPlan = ordinaryPlan();
	selected.credentialPlan->policy = dtape_exec_credential_policy_trusted_set_id;
	check(process._selectedExecStandardPlanStatusLocked(selected, true) == -EOPNOTSUPP,
		"restricted completion requires a supervisor and descriptor disposition");
	selected.credentialPlan.reset();
	const SupervisorStandardObservation::Binding admitBinding{
		3, getpid(), process.eternalID(), process._execImageSequence, selected.attempt,
		dserver_exec_startup_admit, 0};
	auto confirmBinding = admitBinding;
	confirmBinding.phase = dserver_exec_startup_confirm;
	process._imageMemory = RetainedImageMemoryFixture::image(admitBinding.processIdentity, admitBinding.imageSequence);
	process._pidfd = std::make_shared<FD>(static_cast<int>(syscall(SYS_pidfd_open, getpid(), 0)));
	check(process._pidfd->fd() >= 0, "disposition fixture retains its actual native lifetime");
	FD reader, writer;
	auto pipe = NativePipe::create(reader, writer);
	auto duplicateInputs = [&] {
		std::array<FD, 3> descriptors;
		descriptors[0] = FD(fcntl(reader.fd(), F_DUPFD_CLOEXEC, 3));
		descriptors[1] = FD(fcntl(writer.fd(), F_DUPFD_CLOEXEC, 3));
		if (descriptors[0].fd() < 3 || descriptors[1].fd() < 3) std::abort();
		return descriptors;
	};
	auto inputs = duplicateInputs();
	Filesystem::ExecStandardDescriptors::Observation observed;
	check(Filesystem::ExecStandardDescriptors::observe(inputs, {}, observed) == 0,
		"native input inspection observes two actual pipe objects and a closed slot");
	selected.admittedStandardDescriptors = Process::pipeSnapshot(selected.session, process.eternalID(),
		process._execImageSequence, selected.attempt, observed, pipe);
	int sockets[2];
	check(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) == 0,
		"preservation phases use one actual authenticated native channel");
	process._replacementImageMemoryCapture = RetainedImageMemoryFixture::capture(
		FD(sockets[0]), true, admitBinding, process._imageMemory, true);
	unsigned exchanges = 0;
	std::thread supervisor([peer = FD(sockets[1]), &observed, &exchanges] {
		for (uint32_t phase : {uint32_t(dserver_exec_startup_admit), uint32_t(dserver_exec_startup_confirm)}) {
			std::array<uint8_t, SupervisorStandardObservation::requestSize> request{};
			if (recv(peer.fd(), request.data(), request.size(), 0) != static_cast<ssize_t>(request.size())) return;
			SupervisorStandardObservation::Binding binding{};
			std::memcpy(&binding, request.data(), sizeof(binding));
			if (binding.phase != phase) return;
			std::array<uint8_t, SupervisorStandardObservation::responseSize> response{};
			std::memcpy(response.data(), request.data(), request.size());
			for (size_t index = 0; index < observed.slots.size(); ++index) {
				const auto& native = observed.slots[index];
				const SupervisorStandardObservation::Slot slot{
					uint32_t(native.open), native.descriptorFlags, uint32_t(native.statusFlags), uint32_t(native.mode),
					uint64_t(native.device), uint64_t(native.inode), uint64_t(native.specialDevice)};
				std::memcpy(response.data() + request.size() + index * sizeof(slot), &slot, sizeof(slot));
			}
			if (send(peer.fd(), response.data(), response.size(), MSG_NOSIGNAL) !=
				static_cast<ssize_t>(response.size())) return;
			++exchanges;
		}
	});
	check(process._replacementImageMemoryCapture->observeStandards(admitBinding, process._imageMemory,
		process._pidfd->fd(), selected.admittedSupervisorStandards) == 0,
		"Admit creates the first immutable independent source-bound observation");
	selected.admittedSupervisorLifetime = process._pidfd;
	selected.startupAdmitted = true;
	check(process._selectedExecStandardPlanStatusLocked(selected, false) == -EPROTO,
		"the opted phase cannot omit its source-owning plan");
	selected.standardPlan = Process::preservePlan(selected.admittedStandardDescriptors,
		selected.admittedSupervisorStandards, process._pidfd, std::move(inputs));
	check(selected.standardPlan->status() == 0 && selected.standardPlan->openMask() == 3 &&
		process._selectedExecStandardPlanStatusLocked(selected, false) == 0,
		"an accepted ordinary plan contains exactly the two open sources");
	check(process._selectedExecStandardPlanStatusLocked(selected, true) == -EPROTO,
		"completion requires Confirm even after successful Admit and plan issuance");
	std::array<FD, 3> reply;
	check(selected.standardPlan->duplicate(reply) == 0 && reply[0].fd() >= 3 && reply[1].fd() >= 3 &&
		reply[2].fd() == -1 && (fcntl(reply[0].fd(), F_GETFD) & FD_CLOEXEC) &&
		(fcntl(reply[1].fd(), F_GETFD) & FD_CLOEXEC),
		"plan reply references stay private and preserve the closed slot");
	const int originalFlags = fcntl(writer.fd(), F_GETFL);
	check(originalFlags >= 0 && fcntl(reply[1].fd(), F_SETFL, originalFlags | O_NONBLOCK) == 0 &&
		(fcntl(writer.fd(), F_GETFL) & O_NONBLOCK),
		"a reply reference retains the original open-file-description status state");
	std::array<FD, 3> drifted;
	check(selected.standardPlan->duplicate(drifted) == -ESTALE &&
		!drifted[0] && !drifted[1] && !drifted[2],
		"ordinary reissue refuses changed shared flags without releasing partial aliases");
	check(fcntl(reply[1].fd(), F_SETFL, originalFlags) == 0,
		"the native shared-state control restores its original flags before Confirm");
	const int firstReply = reply[0].fd(), secondReply = reply[1].fd();
	check(selected.standardPlan->duplicate(reply) == -EBUSY && reply[0].fd() == firstReply &&
		reply[1].fd() == secondReply && reply[2].fd() == -1,
		"a nonempty output is preserved instead of partially replaced");
	for (unsigned variant = 0; variant < 2; ++variant) {
		auto unsupported = Process::pipeSnapshot(selected.session, process.eternalID(),
			process._execImageSequence, selected.attempt, observed, pipe);
		Process::changeSlot(*unsupported, 0, variant ? Filesystem::ExecStandardDescriptors::Kind::NativePipe :
			Filesystem::ExecStandardDescriptors::Kind::UnsupportedNative, variant ? DSERVER_EXEC_STANDARD_CLOEXEC : 0);
		auto refused = Process::preservePlan(unsupported, selected.admittedSupervisorStandards,
			process._pidfd, duplicateInputs());
		check(refused->status() == -EOPNOTSUPP,
			"opted preservation refuses unknown native objects and post-exec CLOEXEC aliases");
	}
	{
		auto incomplete = duplicateInputs();
		incomplete[1] = FD();
		auto refused = Process::preservePlan(selected.admittedStandardDescriptors,
			selected.admittedSupervisorStandards, process._pidfd, std::move(incomplete));
		check(refused->status() == -ESTALE, "an open observation cannot substitute a missing source reference");
	}
	auto confirmation = std::make_shared<Process::ExecStandardConfirmation>();
	confirmation->plan = selected.standardPlan;
	confirmation->standards = Process::pipeSnapshot(selected.session, process.eternalID(),
		process._execImageSequence, selected.attempt, observed, pipe);
	confirmation->lifetime = process._pidfd;
	check(process._replacementImageMemoryCapture->observeStandards(confirmBinding, process._imageMemory,
		process._pidfd->fd(), confirmation->supervisor) == 0,
		"Confirm obtains a separate immutable post-install observation");
	supervisor.join();
	check(exchanges == 2 && confirmation->supervisor != selected.admittedSupervisorStandards,
		"the channel performs one exchange for each phase without replacing Admit");
	selected.standardConfirmation = confirmation;
	check(process._selectedExecStandardPlanStatusLocked(selected, true) == 0,
		"completion accepts an exact plan and matching confirmed phase owner");
	selected.credentialPlan = ordinaryPlan();
	selected.credentialPlan->policy = dtape_exec_credential_policy_trusted_set_id;
	check(process._selectedExecStandardPlanStatusLocked(selected, true) == -EPERM,
		"confirmed ordinary preservation cannot satisfy restricted slot authority");
	selected.credentialPlan.reset();
	check(fcntl(reply[1].fd(), F_SETFL, originalFlags ^ O_NONBLOCK) == 0 &&
		selected.standardPlan->verifySourceFlags() == -ESTALE,
		"post-Confirm mutation through a reply alias invalidates the completion sample");
	check(fcntl(reply[1].fd(), F_SETFL, originalFlags) == 0 &&
		selected.standardPlan->verifySourceFlags() == 0,
		"unchanged retained sources pass the pre-commit flag sample");
	const auto acceptedConfirmation = confirmation->supervisor;
	confirmation->supervisor = selected.admittedSupervisorStandards;
	check(process._selectedExecStandardPlanStatusLocked(selected, true) == -ESTALE,
		"an Admit receipt cannot stand in for Confirm");
	confirmation->supervisor = acceptedConfirmation;
	confirmation->plan = Process::preservePlan(selected.admittedStandardDescriptors,
		selected.admittedSupervisorStandards, process._pidfd, duplicateInputs());
	check(process._selectedExecStandardPlanStatusLocked(selected, true) == -ESTALE,
		"equivalent numeric objects cannot replace the exact confirmed plan owner");
	confirmation->plan = selected.standardPlan;
	auto altered = observed;
	altered.slots[1].statusFlags ^= O_NONBLOCK;
	confirmation->standards = Process::pipeSnapshot(selected.session, process.eternalID(),
		process._execImageSequence, selected.attempt, altered, pipe);
	check(process._selectedExecStandardPlanStatusLocked(selected, true) == -ESTALE,
		"Confirm cannot replace an admitted slot's native status flags");
	confirmation->standards = Process::pipeSnapshot(selected.session, process.eternalID(),
		process._execImageSequence, selected.attempt, observed, pipe);
	confirmation->lifetime = std::make_shared<FD>(fcntl(process._pidfd->fd(), F_DUPFD_CLOEXEC, 3));
	check(process._selectedExecStandardPlanStatusLocked(selected, true) == -ESTALE,
		"Confirm retains the exact accepted native lifetime owner");
	confirmation->lifetime = process._pidfd;
	// Aliasing shared pointers expose the same address under an unrelated
	// control block. The fixture keeps each real owner alive throughout.
	auto foreign = std::make_shared<int>(0);
	confirmation->lifetime = std::shared_ptr<FD>(foreign, process._pidfd.get());
	check(process._selectedExecStandardPlanStatusLocked(selected, true) == -ESTALE,
		"Confirm cannot borrow a lifetime address under an unrelated owner");
	confirmation->lifetime = process._pidfd;
	process._pidfd = std::shared_ptr<FD>(foreign, confirmation->lifetime.get());
	check(process._selectedExecStandardPlanStatusLocked(selected, true) == -ESTALE,
		"Admit rejects a substituted process lifetime owner");
	process._pidfd = confirmation->lifetime;
	auto borrowedPipe = std::shared_ptr<NativePipe>(foreign, pipe.get());
	auto borrowedSnapshot = Process::pipeSnapshot(selected.session, process.eternalID(),
		process._execImageSequence, selected.attempt, observed, borrowedPipe);
	check(!selected.admittedStandardDescriptors->sameObservation(*borrowedSnapshot),
		"the same pipe address under a different owner cannot confirm an admitted slot");
	borrowedSnapshot.reset();
	Process::setAttachment(selected.session, 13);
	check(process._selectedExecStandardPlanStatusLocked(selected, true) == -ESTALE,
		"a changed filesystem attachment invalidates the plan and its confirmation");
	Process::setAttachment(selected.session, 12);
	std::shared_ptr<const SupervisorStandardObservation> repeatedAdmit, repeatedConfirm;
	check(process._replacementImageMemoryCapture->observeStandards(admitBinding, process._imageMemory,
		process._pidfd->fd(), repeatedAdmit) == 0 && repeatedAdmit == selected.admittedSupervisorStandards &&
		process._replacementImageMemoryCapture->observeStandards(confirmBinding, process._imageMemory,
			process._pidfd->fd(), repeatedConfirm) == 0 && repeatedConfirm == confirmation->supervisor,
		"accepted phase repeats reuse their separate receipts after the supervisor exits");
	check(process._selectedExecStandardPlanStatusLocked(selected, true) == 0,
		"all refusal controls preserve the accepted plan and Confirm state");
	repairDispositionControls(process, selected, observed, pipe, reader, writer);
	for (auto& descriptor : reply) descriptor = FD();
	writer = FD();
	check(fcntl(reader.fd(), F_SETFL, O_NONBLOCK) == 0, "retirement control uses a nonblocking pipe reader");
	char byte;
	errno = 0;
	check(read(reader.fd(), &byte, 1) == -1 && errno == EAGAIN,
		"the active attempt alone retains the exact preserved writer");
	selected.standardPlan.reset();
	errno = 0;
	check(read(reader.fd(), &byte, 1) == -1 && errno == EAGAIN,
		"the immutable confirmation keeps its exact plan alive until attempt retirement");
	selected.standardConfirmation.reset();
	confirmation.reset();
	check(read(reader.fd(), &byte, 1) == 0,
		"retiring the last attempt owner releases endpoints while provenance snapshots remain");
}

static void admissionControls() {
	const auto plan = ordinaryPlan();
	using Policy = Filesystem::ExecutablePrivilegePolicy;
	using Metadata = Filesystem::Records::Metadata;
	Metadata metadata{};
	metadata.kind = Filesystem::Records::Kind::Regular;
	metadata.uid = plan.executable_uid;
	metadata.gid = plan.executable_gid;
	metadata.mode = plan.executable_mode;
	const auto ordinaryStatus = [&](const Metadata& value, const dtape_exec_credential_plan_t& credentials,
		Policy policy = Policy::OrdinaryOnly) {
		return ExecAdmission::ordinaryExecutableStatus(policy, value, credentials);
	};
	check(ExecImageAuthority::credentialPolicy(Policy::OrdinaryOnly, metadata) == dtape_exec_credential_policy_ordinary &&
		!ExecImageAuthority::credentialPolicy(Policy::RestrictedCandidate, metadata) &&
		!ExecImageAuthority::credentialPolicy(static_cast<Policy>(0), metadata),
		"checkout selects ordinary credentials only for an ordinary image");
	check(ordinaryStatus(metadata, plan) == 0, "ordinary selected metadata matches the credential plan");
	for (auto kind : {Filesystem::Records::Kind::Directory, Filesystem::Records::Kind::Symlink,
		static_cast<Filesystem::Records::Kind>(0)}) {
		auto invalid = metadata;
		invalid.kind = kind;
		check(ordinaryStatus(invalid, plan) == -EINVAL, "non-regular metadata cannot complete executable admission");
	}
	for (unsigned field = 0; field < 3; ++field) {
		auto invalid = metadata;
		auto invalidPlan = plan;
		switch (field) {
			case 0: invalid.uid = invalidPlan.executable_uid = UINT32_MAX; break;
			case 1: invalid.gid = invalidPlan.executable_gid = UINT32_MAX; break;
			default: invalid.mode = invalidPlan.executable_mode = 010000; break;
		}
		check(ordinaryStatus(invalid, invalidPlan) == -EINVAL,
			"matching malformed executable metadata is not an admission");
	}

	for (unsigned field = 0; field < 3; ++field) {
		auto changed = metadata;
		switch (field) {
			case 0: ++changed.uid; break;
			case 1: ++changed.gid; break;
			default: changed.mode ^= 0010; break;
		}
		check(ordinaryStatus(changed, plan) == -ESTALE, "each selected metadata field must match");
		check(ordinaryStatus(changed, plan, static_cast<Policy>(0)) == -EOPNOTSUPP,
			"unsupported image policy is refused before stale metadata");
	}
	for (uint16_t bit : {04000, 02000}) {
		auto changed = metadata;
		changed.mode |= bit;
		check(ExecImageAuthority::credentialPolicy(Policy::RestrictedCandidate, changed) ==
			dtape_exec_credential_policy_trusted_set_id &&
			!ExecImageAuthority::credentialPolicy(Policy::OrdinaryOnly, changed),
			"set-ID images require a restricted plan before publication checks");
		auto changedPlan = plan;
		changedPlan.executable_mode = changed.mode;
		check(ordinaryStatus(changed, changedPlan) == -EOPNOTSUPP,
			"matching set-ID metadata is not ordinary admission");
	}
	auto restrictedMetadataPlan = plan;
	restrictedMetadataPlan.policy = dtape_exec_credential_policy_trusted_set_id;
	check(ordinaryStatus(metadata, restrictedMetadataPlan) == -EOPNOTSUPP,
		"restricted credential policy is not ordinary admission");
	auto highMetadata = metadata;
	auto highPlan = plan;
	highMetadata.uid = highPlan.executable_uid = UINT32_MAX - 1;
	highMetadata.gid = highPlan.executable_gid = UINT32_MAX - 2;
	check(ordinaryStatus(highMetadata, highPlan) == 0, "high unsigned ordinary IDs retain exact equality");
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
		auto reserved = plan;
		reserved.before.*field = UINT32_MAX;
		check(!ExecAdmission::prepare(17, 3, reserved),
			"no reserved real, effective or saved UID/GID can create an admission");
		check(ordinaryStatus(metadata, reserved) == -EINVAL,
			"completion cannot accept a reserved credential baseline");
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
	check(!ExecAdmission::prepare(17, 3, restrictedPlan),
		"restricted policy cannot be issued for an ordinary-mode executable");
	restrictedPlan.executable_mode |= 04000;
	auto restrictedMetadata = metadata;
	restrictedMetadata.mode = restrictedPlan.executable_mode;
	auto restricted = ExecAdmission::prepareForImage(17, 3, Policy::RestrictedCandidate,
		restrictedMetadata, restrictedPlan);
	check(!ExecAdmission::prepareForImage(17, 3, Policy::OrdinaryOnly, restrictedMetadata, restrictedPlan),
		"ordinary image cannot be substituted into restricted candidate requirements");
	check(!ExecAdmission::prepareForImage(17, 3, Policy::RestrictedCandidate, metadata, restrictedPlan),
		"restricted candidate requires authored set-ID mode");
	auto mismatchedRestricted = restrictedMetadata;
	++mismatchedRestricted.uid;
	check(!ExecAdmission::prepareForImage(17, 3, Policy::RestrictedCandidate, mismatchedRestricted, restrictedPlan),
		"restricted candidate cannot substitute a different guest owner");
	check(!ExecAdmission::prepareForImage(17, 3, Policy::RestrictedCandidate, restrictedMetadata, plan),
		"restricted candidate cannot use an ordinary credential plan");
	auto noExecuteMetadata = restrictedMetadata;
	auto noExecutePlan = restrictedPlan;
	noExecuteMetadata.mode = noExecutePlan.executable_mode = 06000;
	check(!ExecAdmission::prepareForImage(17, 3, Policy::RestrictedCandidate, noExecuteMetadata, noExecutePlan),
		"restricted candidate cannot enter requirements without an execute bit");
	check(ordinaryStatus(restrictedMetadata, restrictedPlan, Policy::RestrictedCandidate) == -EOPNOTSUPP,
		"restricted candidate remains ineligible for ordinary startup or completion");
	check(restricted && restricted->bindingStatus(17, 3, restrictedPlan, dserver_exec_startup_restricted) == 0 &&
		restricted->bindingStatus(17, 4, restrictedPlan, dserver_exec_startup_restricted) == -ESTALE &&
		restricted->bindingStatus(17, 3, restrictedPlan, dserver_exec_startup_ordinary_restore) == -EPROTO,
		"restricted preparation binds the exact attempt and disposition before activation");
	check(restricted && restricted->observers() == ExecAdmission::Observers::ResetBeforeCredentials &&
		restricted->standardDescriptors() == ExecAdmission::StandardDescriptors::AuthoritativeSlots &&
		restricted->status(17, 3, restrictedPlan, dserver_exec_startup_restricted) == -EOPNOTSUPP,
		"a trusted-policy plan names missing requirements without activating them");
	{
		Process native;
		auto candidate = std::make_shared<Process::PreparedExec>();
		auto declaration = std::make_shared<ExecPublication>();
		declaration->uid = restrictedPlan.executable_uid;
		declaration->gid = restrictedPlan.executable_gid;
		declaration->mode = restrictedPlan.executable_mode;
		native._publishedExec = candidate;
		native._execPublication = declaration;
		native._execPidfd = std::make_shared<FD>(syscall(SYS_pidfd_open, getpid(), 0));
		native._activeExecImage = candidate->image = std::make_shared<Filesystem::ReadableObject>();
		native._csImage = std::make_shared<const int>(1);
		candidate->registeredImage = native._csImage;
		candidate->signingGeneration = native._csState.generation;
		candidate->imageSequence = candidate->attempt;
		candidate->credentialPlan = restrictedPlan;
		candidate->publishedAdmission = restricted;
		candidate->predecessorIPCRetired = true;
		check(native._execCompletionStatusLocked(3) == -EPERM, "missing native supervisor prevents publication");
		check(!ExecSupervisor::capture(native._execPidfd, native.id(), 17, 3, candidate->supervisor) &&
			native._publicationAcceptedLocked(), "registration is bound to the pinned executing process");
		check(native._execCompletionStatusLocked(3) == -EOPNOTSUPP,
			"kernel observations alone cannot authorize restricted credential activation");
		++declaration->uid;
		check(native._execCompletionStatusLocked(3) == -ESTALE, "published metadata cannot drift after credential planning");
		--declaration->uid;
		++candidate->credentialPlan->before.saved_uid;
		check(native._execCompletionStatusLocked(3) == -ESTALE, "restricted admission binds the original saved IDs");
		candidate->credentialPlan = restrictedPlan;
		native._csImage = std::make_shared<const int>(1);
		check(native._execCompletionStatusLocked(3) == -EPERM, "a replacement signature owner invalidates completion");
	}
	for (auto field : ids) {
		auto malformed = restrictedPlan;
		malformed.before.*field = UINT32_MAX;
		check(!ExecAdmission::prepare(17, 3, malformed),
			"restricted admission also refuses a reserved credential baseline");
	}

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
	selected.credentials.supplementaryGroups = {20, 80};
	process._groups = {20, 81};
	check(process._selectedExecStartupStatusLocked(selected) == -ESTALE,
		"changed membership invalidates the selected credential snapshot");
	process._groups = selected.credentials.supplementaryGroups;
	check(process._selectedExecStartupStatusLocked(selected) == 0, "matching supplementary groups accepted");
	process._groups.pop_back();
	check(process._selectedExecStartupStatusLocked(selected) == -ESTALE, "lost group invalidates completion");
	process._groups.clear();
	selected.credentials.supplementaryGroups.clear();
	{
		auto tracer = std::make_shared<Process>();
		Process native;
		native._nspid = 2;
		native._execPublication = std::make_shared<const ExecPublication>();
		check(!native.setTracerProcess(tracer), "protected native replacement blocks attach");
		native._execPublication.reset();
		native.task.protectedImage = true;
		check(!native.setTracerProcess(tracer), "restricted task remains protected after attempt retirement");
		native.task.protectedImage = false;
		check(native.setTracerProcess(tracer), "ordinary tracing resumes after publication retirement");
		auto image = std::make_shared<Process::PreparedExec>(selected);
		process._pendingSelectedExec = image;
		image->credentialPlan.reset();
		check(!process.setTracerProcess(tracer), "unclassified selected attempt blocks attach");
		image->credentialPlan = restrictedPlan;
		check(!process.setTracerProcess(tracer), "pending restricted attempt blocks attach");
		process._activeSelectedExec = std::move(process._pendingSelectedExec);
		check(!process.setTracerProcess(tracer), "active restricted attempt blocks attach");
		image->credentialPlan = plan;
		check(process.setTracerProcess(tracer), "ordinary attempt allows attach");
		check(!process.setTracerProcess(tracer), "duplicate attach remains denied");
		check(process._selectedExecStartupStatusLocked(selected) == 0, "ordinary phase preserves tracer");
		process._activeSelectedExec.reset();
		selected.credentialPlan = restrictedPlan;
		selected.startup->admission = restricted;
		selected.startup->disposition = dserver_exec_startup_restricted;
		check(process._selectedExecStartupStatusLocked(selected) == -EPERM, "existing tracer refuses restricted phase");
		tracer.reset();
		check(process._selectedExecStartupStatusLocked(selected) == -EOPNOTSUPP,
			"tracer expiry does not prove observer retirement");
		selected.credentialPlan = plan;
		selected.startup->admission = admission;
		selected.startup->disposition = dserver_exec_startup_ordinary_restore;
	}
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
}

static void observerControls() {
	const auto ordinary = dtape_exec_credential_policy_ordinary;
	const auto restricted = dtape_exec_credential_policy_trusted_set_id;
	check(ExecObservers::retirementStatus(ordinary, false) == 0, "ordinary exec preserves observers");
	check(ExecObservers::retirementStatus(restricted, false) == -EPROTO, "pending IPC retirement");
	check(ExecObservers::retirementStatus(restricted, true) == 0, "predecessor IPC retirement observed");
	check(ExecObservers::tracerStatus(ExecObservers::Requirement::ResetBeforeCredentials, true) == -EPERM,
		"IPC retirement cannot replace tracer exclusion");
}

static void descriptorControls() {
	supervisorPairControls();
	supervisorExit(true, 1);
	supervisorExit(true, 2);
	supervisorExit(true);
	supervisorExit(false);
	supervisorPhaseControls();
	standardDispositionControls();
}

int main(int argc, char** argv) {
	if (argc == 1) {
		admissionControls();
		observerControls();
		descriptorControls();
	} else if (argc == 2 && !std::strcmp(argv[1], "admission")) admissionControls();
	else if (argc == 2 && !std::strcmp(argv[1], "observers")) observerControls();
	else if (argc == 2 && !std::strcmp(argv[1], "descriptors")) descriptorControls();
	else return 2;
	std::printf("PASS exec_admission %u controls (no native execution or restricted qualification)\n", checks);
	return 0;
}
