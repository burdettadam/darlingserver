// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise both production caches without starting a loader or transferring
// a memory right. Inert descriptors stand in only for a completed receipt.
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/supervisor-transport.hpp>
#include <darlingserver/exec-standard-plan.hpp>
#include <darlingserver/filesystem-process-state.hpp>
#include <cstdlib>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <type_traits>

namespace DarlingServer {
static void check(bool ok) { if (!ok) std::abort(); }

static FD pin(pid_t pid) {
	FD result(syscall(SYS_pidfd_open, pid, 0));
	check(result.fd() >= 0);
	return result;
}

class NativeNullFixture {
public:
	static int capture(std::shared_ptr<const NativeNull>& output) { return NativeNull::capture(output); }
};

class Process {
	using Binding = SupervisorCaptureBinding;
	using Image = std::shared_ptr<const RetainedImageMemory>;

	static Image receipt(const Binding& binding, pid_t supervisor) {
		FD inert(open("/dev/null", O_RDONLY | O_CLOEXEC));
		check(inert.fd() >= 0);
		return Image(new RetainedImageMemory(std::move(inert), pin(supervisor),
			binding.processIdentity, binding.imageSequence));
	}

	template<class Capture>
	static void bind(Capture& owner, const Binding& binding) {
		if constexpr (std::is_same_v<Capture, ReplacementImageMemoryCapture>)
			owner._processIdentity = binding.processIdentity;
	}

public:
	static void issuedStandards(unsigned scenario, bool installed = false) {
		int pair[2]; check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
		const ucred peer{getpid(), getuid(), getgid()};
		FD service(pair[1]);
		check(!SupervisorTransport::prepareChannel(service.fd(), peer));
		auto owner = std::shared_ptr<ReplacementImageMemoryCapture>(new ReplacementImageMemoryCapture(
			getpid(), FD(pair[0]), peer, true, true, SupervisorMemoryMode::WriteOnly, true));
		const Binding memory{2, getpid(), 17, 2};
		auto image = receipt(memory, getpid());
		owner->_processIdentity = memory.processIdentity;
		owner->_capture.binding = memory;
		owner->_capture.image = image;
		auto lifetime = std::make_shared<FD>(pin(getpid()));
		using Protocol = SupervisorStandardProtocol;
		const Protocol::Binding admit{3, getpid(), 17, 2, 2, dserver_exec_startup_admit, 0};
		const bool startupIssue = scenario >= 4;
		std::optional<Protocol::Command> command;
		if (installed) {
			owner->_holdCompletion.store(true);
			command = Protocol::Command{12345, {1, 2, 3}, 0, 20, 04755};
		}
		std::shared_ptr<const NativeNull> startup;
		std::array<FD, 3> originals;
		std::array<FD, 3> inherited;
		std::shared_ptr<NativePipe> pipe;
		Protocol::Slots slots{};
		const bool detached = scenario >= 9;
		if (detached) {
			check(!NativeNullFixture::capture(startup));
			NativeStandardSnapshot initial, fresh;
			FD source;
			check(!startup->duplicate(source));
			for (size_t i = 0; i < inherited.size(); ++i) {
				check(!initial.record(i, FD(fcntl(source.fd(), F_DUPFD_CLOEXEC, 3))));
				NativeStandardMetadata m;
				check(!NativeStandardMetadata::read(initial.slots[i].fd(), 0, m));
				slots[i] = {1, 0, static_cast<uint32_t>(m.statusFlags), m.mode, m.device, m.inode, m.specialDevice};
			}
			check(!startup->issueDetached(initial, fresh));
			inherited = std::move(initial.slots);
			originals = std::move(fresh.slots);
			if (scenario == 10) {
				originals[2] = FD();
				check(!startup->duplicate(originals[2]));
			}
			if (scenario == 11) for (auto& fd : originals) fd = FD(fcntl(source.fd(), F_DUPFD_CLOEXEC, 3));
		} else if (scenario >= 7) {
			pipe = NativePipe::create(inherited[0], inherited[1]);
			inherited[2] = FD(fcntl(inherited[1].fd(), F_DUPFD_CLOEXEC, 3));
			for (size_t i = 0; i < inherited.size(); ++i) {
				NativeStandardMetadata m;
				check(!NativeStandardMetadata::read(inherited[i].fd(), 0, m));
				slots[i] = {1, 0, static_cast<uint32_t>(m.statusFlags), m.mode, m.device, m.inode, m.specialDevice};
				if (i == 2 && scenario == 7) originals[i] = FD(fcntl(originals[1].fd(), F_DUPFD_CLOEXEC, 3));
				else check(!pipe->privateEndpoint(m.statusFlags, originals[i]));
			}
		} else if (startupIssue) {
			check(!NativeNullFixture::capture(startup));
			for (auto& slot : originals) check(!startup->duplicate(slot));
			if (scenario == 6) check(!fcntl(originals[2].fd(), F_SETFL, O_NONBLOCK));
		}
		std::thread observer([&] {
			pollfd wait{service.fd(), POLLIN, 0}; check(poll(&wait, 1, 2000) == 1);
			Protocol::Response response{}; FD first, second;
			check(!Protocol::encodeResponse(admit, slots, response, startupIssue));
			if (installed) {
				Protocol::CommandRequest request{}, expected{};
				check(!receiveSupervisorPacket(service.fd(), peer, &request, sizeof(request), 0, first, second));
				check(!Protocol::encodeCommand(admit, *command, expected) && !memcmp(&request, &expected, sizeof(request)));
				check(le32toh(request.header.format) == 17 && le64toh(request.image.size) == 12345 &&
					le32toh(request.image.gid) == 20 && le32toh(request.image.mode) == 04755);
				response.echo = request.header;
			} else {
				Protocol::Request request{}, expected{};
				check(!receiveSupervisorPacket(service.fd(), peer, &request, sizeof(request), 0, first, second));
				check(!Protocol::encode(admit, expected, startupIssue) && !memcmp(&request, &expected, sizeof(request)));
			}
			if (startupIssue) {
				const int rights[] = {originals[0].fd(), originals[1].fd(), originals[scenario == 5 ? 1 : 2].fd()};
				check(!sendSupervisorPacket3(service.fd(), &response, sizeof(response), rights, 3));
			} else check(!sendSupervisorPacket(service.fd(), &response, sizeof(response)));
		});
		std::shared_ptr<const SupervisorStandardObservation> observation;
		check(owner->observeStandards({}, admit, image, lifetime->fd(), observation, startupIssue, command).succeeded());
		observer.join();
		if (startupIssue) {
			std::shared_ptr<const SupervisorStandardObservation> repeat;
			check(owner->observeStandards({}, admit, image, lifetime->fd(), repeat).error == -ESTALE);
			if (installed) {
				auto stale = *command;
				stale.digest[4] ^= 1;
				check(owner->observeStandards({}, admit, image, lifetime->fd(), repeat, true).error == -EPROTO);
				check(owner->observeStandards({}, admit, image, lifetime->fd(), repeat, true, stale).error == -ESTALE);
				stale = *command;
				stale.gid++;
				check(owner->observeStandards({}, admit, image, lifetime->fd(), repeat, true, stale).error == -ESTALE);
			}
			check(owner->observeStandards({}, admit, image, lifetime->fd(), repeat, true, command).succeeded() &&
				repeat == observation);
		}
		if (scenario >= 3) {
			// Supply the matching guest classifications, then use the real
			// plan and sender. Scenario 8 splits a redirected writer.
			auto session = std::make_shared<Filesystem::ProcessState>();
			session->attachment = 1;
			auto table = std::make_shared<Filesystem::ExecStandardDescriptors>();
			table->_session = session;
			table->_process = admit.processIdentity;
			table->_attachment = session->attachment;
			table->_image = admit.imageSequence;
			table->_attempt = admit.attempt;
			if (pipe) for (size_t i = 0; i < inherited.size(); ++i) {
				auto& slot = table->_slots[i];
				check(!NativeStandardMetadata::read(inherited[i].fd(), 0, slot.native));
				slot.kind = Filesystem::ExecStandardDescriptors::Kind::NativePipe;
				slot.nativePipe = pipe;
				slot.access = i ? NativePipe::writeAccess : NativePipe::readAccess;
				slot.serial = i + 1;
			}
			if (detached) for (size_t i = 0; i < inherited.size(); ++i) {
				auto& slot = table->_slots[i];
				check(!NativeStandardMetadata::read(inherited[i].fd(), 0, slot.native));
				slot.kind = Filesystem::ExecStandardDescriptors::Kind::NativeNull;
				slot.nativeNull = startup;
				slot.access = NativePipe::readAccess | NativePipe::writeAccess;
			}
			auto bound = *table;
			--bound._image;
			std::shared_ptr<const NativeNull> nullDevice;
			if (detached && scenario != 12) nullDevice = startup;
			else check(!NativeNullFixture::capture(nullDevice));
			std::shared_ptr<const ExecStandardPlan> repair;
			int prepared = ExecStandardPlan::prepare(ExecStandardPlan::Mode::RepairClosed, table,
				observation, lifetime, nullDevice, std::move(inherited), repair, &bound);
			if (scenario == 5 || scenario == 6 || scenario == 8 || scenario >= 10) {
				check(prepared == -ESTALE && !repair);
				return;
			}
			check(!prepared);
			if (detached) check(repair->repairMask() == 0 && repair->openMask() == 7);
			std::array<FD, 3> copies;
			check(!repair->issueRepair(bound, nullDevice, copies));
			std::thread receiver([&] {
				pollfd wait{service.fd(), POLLIN, 0}; check(poll(&wait, 1, 2000) == 1);
				SupervisorIssuedStandards::Frame request{};
				std::array<FD, 3> received;
				check(!receiveSupervisorPacket3(service.fd(), peer, &request, sizeof(request), 3, received));
				check(!SupervisorIssuedStandards::validateRepair(request, admit));
				check(!repair->verifyAliases(received));
				if (startupIssue) check(!NativeStandardSnapshot::compareAliases(originals, received));
				check(!sendSupervisorPacket(service.fd(), &request, sizeof(request)));
			});
			auto issue = [&] {
				return owner->escrowStandards({}, admit, image, lifetime, repair, copies, &bound, nullDevice);
			};
			check(issue().succeeded());
			receiver.join();
			char byte;
			check(issue().succeeded() && recv(service.fd(), &byte, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN);
			return;
		}
		auto standards = std::make_shared<const Filesystem::ExecStandardDescriptors>();
		auto prepare = [&] {
			std::shared_ptr<const ExecStandardPlan> result;
			check(!ExecStandardPlan::prepare(ExecStandardPlan::Mode::PreserveExisting, standards,
				observation, lifetime, {}, {}, result));
			return result;
		};
		auto plan = prepare();
		check(plan->status() == -EPROTO); // Classification still belongs to final Process publication.
		std::array<FD, 3> copies;
		check(!plan->duplicate(copies));
		auto issue = [&](const NativeWorkContext& context = {}) {
			return owner->escrowStandards(context, admit, image, lifetime, plan, copies);
		};
		SupervisorIssuedStandards::Frame expected{};
		check(!SupervisorIssuedStandards::encode(admit, dserver_exec_standard_plan_preserve, 0, expected));
		char byte;
		if (scenario == 0) {
			check(issue(NativeWorkContext([] { return true; })).stop == NativeWorkStop::Cancelled);
			check(!owner->_issuedPhase.attempted && owner->_channel.fd() >= 0);
			check(recv(service.fd(), &byte, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN);
		}
		if (scenario == 2) {
			check(issue(NativeWorkContext([&] {
				return recv(service.fd(), &byte, 1, MSG_PEEK | MSG_DONTWAIT) > 0;
			})).stop == NativeWorkStop::Cancelled);
			check(owner->_issuedPhase.attempted && !owner->_issuedPhase.accepted && owner->_channel.fd() < 0);
			SupervisorIssuedStandards::Frame received{}; std::array<FD, 3> rights;
			check(!receiveSupervisorPacket3(service.fd(), peer, &received, sizeof(received), 0, rights));
			check(!memcmp(&received, &expected, sizeof(expected)));
			check(issue().error == -EPIPE && recv(service.fd(), &byte, 1, MSG_DONTWAIT) == 0);
			return;
		}
		std::thread receiver([&] {
			pollfd wait{service.fd(), POLLIN, 0}; check(poll(&wait, 1, 2000) == 1);
			SupervisorIssuedStandards::Frame received{}; std::array<FD, 3> rights;
			check(!receiveSupervisorPacket3(service.fd(), peer, &received, sizeof(received), 0, rights));
			check(!memcmp(&received, &expected, sizeof(expected)));
			if (scenario == 1) received.attempt = htole64(le64toh(received.attempt) + 1);
			check(!sendSupervisorPacket(service.fd(), &received, sizeof(received)));
		});
		const auto result = issue(); receiver.join();
		if (scenario == 1) {
			check(result.error == -ESTALE && owner->_channel.fd() < 0 && !owner->_issuedPhase.accepted);
			check(issue().error == -ESTALE && recv(service.fd(), &byte, 1, MSG_DONTWAIT) == 0);
			return;
		}
		check(result.succeeded() && owner->_issuedPhase.accepted && plan->status() == -EPROTO);
		check(issue().succeeded());
		auto equivalent = prepare();
		check(owner->escrowStandards({}, admit, image, lifetime, equivalent, copies).error == -ESTALE);
		check(issue().succeeded() && recv(service.fd(), &byte, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN);
		plan.reset();
		check(owner->escrowStandards({}, admit, image, lifetime, equivalent, copies).error == -ESTALE);
		auto foreignLifetime = std::make_shared<FD>(pin(getpid()));
		check(owner->escrowStandards({}, admit, image, foreignLifetime, equivalent, copies).error == -ESTALE);
		check(owner->_channel.fd() < 0 && recv(service.fd(), &byte, 1, MSG_DONTWAIT) == 0);
	}

	template<class Capture>
	static void replay(Binding binding, bool retireSupervisor) {
		int gate[2];
		check(!pipe2(gate, O_CLOEXEC));
		FD reader(gate[0]), writer(gate[1]);
		const auto child = fork();
		check(child >= 0);
		if (!child) {
			close(writer.fd());
			char c;
			_exit(read(reader.fd(), &c, 1) == 0 ? 0 : 1);
		}
		const auto supervisor = retireSupervisor ? child : getpid();
		binding.nativeProcess = retireSupervisor ? getpid() : child;
		auto lifetime = pin(binding.nativeProcess);
		auto image = receipt(binding, supervisor);
		Capture owner(binding.nativeProcess, FD(), {supervisor, getuid(), getgid()});
		bind(owner, binding);
		owner._capture.binding = binding;
		owner._capture.image = image;

		// A closed socket is harmless for an exact, live receipt.
		Image output;
		check(!owner.capture(binding, lifetime.fd(), output) && output == image);
		check(image->matches(binding.processIdentity, binding.imageSequence));
		if constexpr (std::is_same_v<Capture, ReplacementImageMemoryCapture>) {
			// Metadata failure poisons future exchanges without erasing
			// a live receipt for the completed image.
			owner._capture.channelError = -EPROTO;
			auto newer = binding;
			++newer.imageSequence;
			check(owner.capture(newer, lifetime.fd(), output) == -EPROTO && output == image);
			output.reset();
			check(!owner.capture(binding, lifetime.fd(), output) && output == image);
		}
		auto sentinel = receipt(binding, getpid());
		output = sentinel;
		auto stale = binding;
		++stale.processIdentity;
		check(owner.capture(stale, lifetime.fd(), output) == -ESTALE && output == sentinel);
		check(owner.capture(binding, -1, output) == -EBADF && output == sentinel);
		writer = FD();
		int status;
		check(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
		check(owner.capture(binding, lifetime.fd(), output) == (retireSupervisor ? -EPIPE : -ESRCH));
		check(output == sentinel);
		if (retireSupervisor) check(!image->matches(binding.processIdentity, binding.imageSequence));
		image.reset();
		check(owner.capture(binding, lifetime.fd(), output) == -ESTALE && output == sentinel);
	}

	template<class Capture>
	static void cancellation(const Binding& binding) {
		int pair[2];
		check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
		Capture owner(getpid(), FD(pair[0]), {getpid(), getuid(), getgid()});
		FD service(pair[1]);
		bind(owner, binding);
		auto lifetime = pin(getpid());
		auto sentinel = receipt(binding, getpid());
		Image output = sentinel;
		auto cancel = [&](NativeWorkContext context) {
			auto result = owner.capture(context, binding, lifetime.fd(), output);
			check(result.stop == NativeWorkStop::Cancelled && output == sentinel);
		};
		cancel(NativeWorkContext([] { return true; }));
		check(!owner._capture.binding && owner._channel.fd() == pair[0]);
		char byte;
		check(recv(service.fd(), &byte, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN);
		cancel(NativeWorkContext([&] {
			return recv(service.fd(), &byte, 1, MSG_PEEK | MSG_DONTWAIT) == 1;
		}));
		check(owner._channel.fd() < 0 && owner._capture.binding);
		check(owner.capture(binding, lifetime.fd(), output) == -EPIPE && output == sentinel);
		if constexpr (std::is_same_v<Capture, ReplacementImageMemoryCapture>) {
			auto newer = binding;
			++newer.imageSequence;
			check(owner.capture(newer, lifetime.fd(), output) == -EPIPE && output == sentinel);
		}
		Binding packet{};
		check(recv(service.fd(), &packet, sizeof(packet), MSG_DONTWAIT) == sizeof(packet));
		check(!std::memcmp(&packet, &binding, sizeof(binding)));
		check(recv(service.fd(), &byte, 1, MSG_DONTWAIT) == 0);
	}

	static void forkChannels() {
		int parent[2], initial[2], replacement[2];
		for (auto pair : {parent, initial, replacement})
			check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
		FD server(parent[1]), first(initial[0]), otherFirst(initial[1]),
			second(replacement[0]), otherSecond(replacement[1]);
		ReplacementImageMemoryCapture owner(getpid(), FD(parent[0]), {getpid(), getuid(), getgid()});
		auto prepare = [&](pid_t process, uint64_t identity) {
			return owner.prepareForkChannels(process, identity, first.fd(), second.fd());
		};
		check(prepare(getpid(), 0) == -ESTALE);
		auto initialImage = receipt({1, getpid(), 17, 0}, getpid());
		check(!owner.bindInitial(initialImage));
		check(prepare(getpid(), 18) == -ESTALE && prepare(0, 17) == -ESTALE);
		{
			std::lock_guard lock(owner._mutex);
			std::thread competing([&] { check(prepare(getpid(), 17) == -EAGAIN); });
			competing.join();
		}
		check(!prepare(getpid(), 17));
		check(owner.prepareForkChannels(getpid(), 17, first.fd(), parent[0]) == -EINVAL);
		owner._capture.channelError = -EPIPE;
		check(prepare(getpid(), 17) == -ESTALE);
	}

	template<class Capture>
	static void exercise(Binding binding) {
		replay<Capture>(binding, false);
		replay<Capture>(binding, true);
		cancellation<Capture>(binding);
	}
};
}

int main() {
	using namespace DarlingServer;
	alarm(10);
	for (unsigned scenario = 0; scenario < 13; ++scenario) Process::issuedStandards(scenario);
	Process::issuedStandards(9, true);
	Process::forkChannels();
	Process::exercise<InitialImageMemoryCapture>({1, getpid(), 17, 0});
	Process::exercise<ReplacementImageMemoryCapture>({2, getpid(), 17, 2});
}
