// SPDX-License-Identifier: GPL-3.0-or-later
// Three unprivileged processes exercise the service and launcher wire paths.
// The fixture provides a separate launch record before enrollment.
#include <darlingserver/external-supervisor.hpp>
#include <darlingserver/supervisor-transport.hpp>
#include <cstdlib>
#include <string>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>

using namespace DarlingServer;
using Protocol = SupervisorStandardProtocol;
using Mode = ExternalSupervisor::StandardMode;
enum class Case {
	Normal, WrongAttempt, WrongPhase, ExtraRight, Replay, ConfirmFirst, Exited, Retired, UnknownMode,
	Reopen, StatusFlags, Cloexec, Close, Open, WrongConfirm, NewWorker, Cancel, Timeout, Observe,
	Repair, RepairDuringReply, Substitute, MissingIssue, MissingAuthority, RepairFlags, RepairCloexec, Inherited, RepairCancel
};

static bool repairing(Case scenario) {
	return scenario == Case::Repair || scenario == Case::RepairDuringReply || scenario == Case::Substitute || scenario == Case::MissingIssue ||
		scenario == Case::RepairFlags || scenario == Case::RepairCloexec || scenario == Case::Inherited ||
		scenario == Case::RepairCancel;
}

static bool paired(Case scenario) {
	if (repairing(scenario)) return true;
	switch (scenario) {
		case Case::Normal: case Case::Reopen: case Case::StatusFlags: case Case::Cloexec:
		case Case::Close: case Case::Open: case Case::WrongConfirm: case Case::NewWorker: case Case::Cancel: case Case::Timeout:
			return true;
		default: return false;
	}
}

static void check(bool ok) { if (!ok) std::abort(); }

// Only the service process injects interruptions. No packet or rights have
// reached the peer until the real sendmsg succeeds.
static int mutateIssued = -1;
static unsigned sentPhases;
static bool interruptReplies;
static unsigned replyAttempts;
extern "C" ssize_t __real_sendmsg(int, const msghdr*, int);
extern "C" ssize_t __wrap_sendmsg(int fd, const msghdr* message, int flags) {
	if (interruptReplies) {
		const unsigned step = replyAttempts++ % 3;
		if (step != 2) {
			errno = step ? EAGAIN : EINTR;
			return -1;
		}
	}
	const ssize_t count = __real_sendmsg(fd, message, flags);
	// Change a retained alias after Confirm entered the socket but before
	// the supervisor can complete the response or transfer its hold.
	if (count > 0 && mutateIssued >= 0 && ++sentPhases == 2)
		check(!fcntl(mutateIssued, F_SETFL, O_NONBLOCK));
	return count;
}
static FD pin(pid_t pid) {
	FD fd(syscall(SYS_pidfd_open, pid, 0));
	check(fd.fd() >= 0);
	return fd;
}
static void reap(pid_t pid) {
	int status;
	check(waitpid(pid, &status, 0) == pid && status == 0);
}
static void ready(int fd) {
	pollfd p{fd, POLLIN, 0};
	check(poll(&p, 1, 3000) == 1 && (p.revents & POLLIN));
}
static void pair(int (&fds)[2]) {
	check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds));
	int enable = 1;
	for (int fd : fds) check(!setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable)));
}
static Protocol::Binding binding(pid_t child, uint32_t phase, uint64_t attempt = 7) {
	return {3, child, 91, attempt, attempt, phase, 0};
}

// Keep only a synchronization socket above the standard slots. A failed
// exec must leave the close-on-exec alias intact for the same child's retry.
static void replaceChild(int gate) {
	check(dup2(gate, 3) == 3 && !fcntl(3, F_SETFD, 0));
	const std::string oversized(32 * sysconf(_SC_PAGESIZE), 'x');
	execl("/proc/self/exe", "session", oversized.c_str(), nullptr);
	check(errno == E2BIG);
	check(fcntl(0, F_GETFD) == 0 && fcntl(1, F_GETFD) == FD_CLOEXEC);
	check(fcntl(2, F_GETFD) == -1 && errno == EBADF);
	execl("/proc/self/exe", "session", "--replacement", nullptr);
	std::abort();
}

// Run only in the test child, after the launcher receives Admit. A fresh
// open can preserve all metadata and even the alias relation between 0/1.
static void changeSlots(Case scenario, int issued) {
	if (repairing(scenario)) {
		FD alternate(open("/dev/null", O_RDWR | O_CLOEXEC));
		check(alternate.fd() >= 2);
		int last = scenario == Case::Substitute ? alternate.fd() : issued;
		// An open can itself occupy the closed slot, so retain a high alias.
		FD copy(fcntl(last, F_DUPFD_CLOEXEC, 3));
		check(copy.fd() >= 3);
		alternate = FD();
		check(dup2(issued, 0) == 0 && dup2(issued, 1) == 1 && dup2(copy.fd(), 2) == 2);
		if (scenario == Case::RepairFlags) check(!fcntl(2, F_SETFL, O_NONBLOCK));
		if (scenario == Case::RepairCloexec) check(!fcntl(2, F_SETFD, FD_CLOEXEC));
		return;
	}
	switch (scenario) {
		case Case::Normal:
			check(dup2(1, 0) == 0);
			break;
		case Case::Reopen: {
			FD reopened(open("/dev/null", O_RDWR | O_CLOEXEC));
			check(reopened.fd() >= 2);
			check(dup2(reopened.fd(), 0) == 0 && dup3(reopened.fd(), 1, O_CLOEXEC) == 1);
			break;
		}
		case Case::StatusFlags: check(!fcntl(0, F_SETFL, O_NONBLOCK)); break;
		case Case::Cloexec: check(!fcntl(1, F_SETFD, 0)); break;
		case Case::Close: check(!close(0)); break;
		case Case::Open: check(dup2(0, 2) == 2); break;
		case Case::NewWorker: break;
		case Case::Observe: case Case::Cancel: case Case::Timeout: check(!close(2)); break;
		default: std::abort();
	}
}

static void launcher(int fixture, const ucred& supervisor, Case scenario, int issued) {
	int gate[2];
	check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, gate));
	FD source(scenario == Case::Inherited ? fcntl(issued, F_DUPFD_CLOEXEC, 3) :
		open("/dev/null", O_RDWR | O_CLOEXEC));
	check(source.fd() > 2);
	const bool probeRelease = scenario == Case::Observe || scenario == Case::Cancel || scenario == Case::Timeout;
	FD reader, writer;
	if (probeRelease) {
		int ends[2];
		check(!pipe2(ends, O_CLOEXEC | O_NONBLOCK));
		reader = FD(ends[0]);
		writer = FD(ends[1]);
	}
	auto child = fork();
	check(child >= 0);
	if (!child) {
		close(gate[1]);
		close(fixture);
		check(dup2(source.fd(), 0) == 0 && dup3(source.fd(), 1, repairing(scenario) ? 0 : O_CLOEXEC) == 1);
		if (probeRelease) {
			check(dup2(writer.fd(), 2) == 2);
			writer = FD();
			reader = FD();
		} else check(!close(2));
		close(source.fd());
		check(write(gate[0], ".", 1) == 1);
		char byte;
		auto count = read(gate[0], &byte, 1);
		if (count == 1) {
			changeSlots(scenario, issued);
			check(write(gate[0], ".", 1) == 1);
			count = read(gate[0], &byte, 1);
			if (scenario == Case::Normal && count == 1) replaceChild(gate[0]);
		}
		check(count == 0);
		_exit(0);
	}
	close(gate[0]);
	char ack;
	check(read(gate[1], &ack, 1) == 1);
	auto lifetime = pin(child);
	int channel[2];
	pair(channel);
	check(!sendSupervisorPacket(fixture, &child, sizeof(child), &channel[0], 1));
	close(channel[0]);
	FD control(channel[1]);
	SupervisorEnrollment offer{4, child, {0x49}};
	int descriptor = lifetime.fd();
	check(!sendSupervisorPacket(control.fd(), &offer, sizeof(offer), &descriptor, 1));
	ready(control.fd());
	SupervisorEnrollment echo{};
	FD first, second;
	check(!receiveSupervisorPacket(control.fd(), supervisor, &echo, sizeof(echo), 2, first, second));
	check(!std::memcmp(&offer, &echo, sizeof(echo)));
	check(!SupervisorTransport::prepareChannelPair(first.fd(), second.fd(), supervisor));
	check(read(fixture, &ack, 1) == 1); // service tested the empty channel
	auto phase = [&](uint32_t kind, uint64_t sequence, bool replaced = false) {
		Protocol::Request request{};
		Protocol::Response response{};
		check(!Protocol::encode(binding(child, kind, sequence), request));
		bool started = false;
		SupervisorTransport::Reply reply;
		auto result = SupervisorTransport::exchange(NativeWorkContext{}, second.fd(), supervisor,
			&request, sizeof(request), &response, sizeof(response), 0, descriptor, reply, started);
		check(!SupervisorTransport::supervisorStatus(reply.peer.fd()) && !reply.first && !reply.second);
		check(started && result.succeeded());
		Protocol::Slots slots{};
		check(!Protocol::decode(request, response, slots));
		struct stat st{};
		check(!fstat(source.fd(), &st));
		for (unsigned i : {0u, 1u}) {
			if (replaced && i == 1) {
				check(!slots[i].present);
				continue;
			}
			check(slots[i].present && slots[i].inode == st.st_ino && slots[i].device == st.st_dev &&
				slots[i].mode == st.st_mode && slots[i].specialDevice == st.st_rdev &&
				slots[i].statusFlags == static_cast<unsigned>(fcntl(source.fd(), F_GETFL)));
		}
		check(slots[0].descriptorFlags == 0);
		if (!replaced) check(slots[1].descriptorFlags == (repairing(scenario) ? 0u : DSERVER_EXEC_STANDARD_CLOEXEC));
		if (probeRelease) {
			check(!fstat(writer.fd(), &st));
			check(slots[2].present && slots[2].inode == st.st_ino && slots[2].device == st.st_dev);
		} else if (repairing(scenario) && kind == dserver_exec_startup_confirm) {
			check(slots[2].present && !slots[2].descriptorFlags && slots[2].inode == st.st_ino);
		} else check(!slots[2].present);
	};
	if (paired(scenario) || scenario == Case::Replay || scenario == Case::Observe)
		phase(dserver_exec_startup_admit, 7);
	if (probeRelease || (paired(scenario) && scenario != Case::WrongConfirm)) {
		writer = FD();
		check(write(gate[1], ".", 1) == 1 && read(gate[1], &ack, 1) == 1);
	}
	// Each phase alone would accept an untraced launcher with this new
	// worker. Keep it alive across Confirm to test one retained observation.
	std::thread worker;
	FD finish;
	if (scenario == Case::NewWorker) {
		int hold[2];
		check(!pipe2(hold, O_CLOEXEC));
		finish = FD(hold[1]);
		worker = std::thread([wait = FD(hold[0])] {
			char byte;
			check(read(wait.fd(), &byte, 1) == 0);
		});
	}
	if (scenario == Case::Repair || scenario == Case::RepairDuringReply) {
		phase(dserver_exec_startup_confirm, 7);
	} else if (scenario == Case::Normal) {
		phase(dserver_exec_startup_confirm, 7);
		phase(dserver_exec_startup_admit, 9);
		check(write(gate[1], ".", 1) == 1);
		pid_t replaced = -1;
		check(read(gate[1], &replaced, sizeof(replaced)) == sizeof(replaced) && replaced == child);
		phase(dserver_exec_startup_admit, 10, true);
		phase(dserver_exec_startup_confirm, 10, true);
	} else if (scenario == Case::Cancel || scenario == Case::RepairCancel) {
		// Signal retirement only after receipt of the first reply.
		check(write(fixture, ".", 1) == 1);
	} else if (scenario != Case::Observe && scenario != Case::Timeout) {
		if (scenario == Case::Exited) {
			close(gate[1]);
			reap(child);
		}
		Protocol::Request request{};
		const bool confirm = paired(scenario) || scenario == Case::WrongPhase || scenario == Case::ConfirmFirst;
		const bool changed = scenario == Case::WrongAttempt || scenario == Case::WrongConfirm;
		check(!Protocol::encode(binding(child, confirm ? dserver_exec_startup_confirm : dserver_exec_startup_admit,
			changed ? 8 : 7), request));
		check(!sendSupervisorPacket(second.fd(), &request, sizeof(request), &descriptor, scenario == Case::ExtraRight));
		if (scenario == Case::Retired) {
			// Leave a valid Admit queued and both processes alive. The read
			// half stays open so an incorrect reply would still be observable.
			check(!shutdown(second.fd(), SHUT_WR));
			check(write(fixture, ".", 1) == 1);
		}
	}
	if (scenario != Case::Normal && scenario != Case::Observe && scenario != Case::Repair && scenario != Case::RepairDuringReply) {
		char byte;
		int count = recv(second.fd(), &byte, 1, 0);
		check(!count || (count < 0 && errno == ECONNRESET));
	}
	if (probeRelease) {
		// The service remains alive while this process runs. A leaked
		// writer would keep the pipe open, even after the child closes 2.
		pollfd p{reader.fd(), POLLIN, 0};
		check(poll(&p, 1, 2000) == 1 && (p.revents & POLLHUP));
		check(read(reader.fd(), &ack, 1) == 0);
	}
	if (worker.joinable()) {
		finish = FD();
		worker.join();
	}
	if (scenario != Case::Exited) {
		close(gate[1]);
		reap(child);
	}
}

static void run(Case scenario) {
	int link[2];
	pair(link);
	FD issued;
	if (repairing(scenario)) {
		issued = FD(open("/dev/null", O_RDWR | O_CLOEXEC));
		check(issued.fd() > 2);
	}
	ucred supervisor{getpid(), getuid(), getgid()};
	auto server = fork();
	check(server >= 0);
	if (!server) {
		alarm(6);
		close(link[0]);
		launcher(link[1], supervisor, scenario, issued.fd());
		_exit(0);
	}
	close(link[1]);
	FD fixture(link[0]), control, extra;
	ready(fixture.fd());
	pid_t child = -1;
	const ucred sender{server, getuid(), getgid()};
	check(!receiveSupervisorPacket(fixture.fd(), sender, &child, sizeof(child), 1, control, extra));
	ExternalSupervisor service(sender, {4, child, {0x49}}, pin(server), pin(child),
		FD(open("/proc/self/exe", O_PATH | O_CLOEXEC)));
	const auto admit = binding(child, dserver_exec_startup_admit);
	ExternalSupervisor::IssuedStandards record;
	NativeStandardSnapshot issuedSlots;
	int lastSlot = -1;
	if (repairing(scenario)) {
		for (unsigned i = 0; i < 3; ++i) {
			if (i == 2 && scenario == Case::MissingIssue) continue;
			check(!issuedSlots.record(i, FD(fcntl(issued.fd(), F_DUPFD_CLOEXEC, 3))));
		}
		lastSlot = issuedSlots.slots[2].fd();
		check(!record.retain(admit, std::move(issuedSlots)));
		check(record.retain(admit, {}) == -EALREADY);
	}
	check(service.respondStandards(admit, Mode::PreserveExisting) == -ENOTCONN);
	ready(control.fd());
	interruptReplies = scenario == Case::Normal;
	replyAttempts = 0;
	check(!service.enroll(std::move(control)));
	check(service.respondStandards(admit, Mode::PreserveExisting) == -EAGAIN);
	check(write(fixture.fd(), ".", 1) == 1);
	ready(service.replacement());
	if (scenario == Case::Retired) ready(fixture.fd());
	const int retiredStatus = scenario == Case::Retired ? service.status() : 0;
	if (scenario == Case::Replay) {
		check(!service.respondStandards(admit, Mode::ObserveOnly));
		ready(service.replacement());
	}
	const auto expected = scenario == Case::ConfirmFirst ? binding(child, dserver_exec_startup_confirm) : admit;
	auto mode = paired(scenario) ? Mode::PreserveExisting : Mode::ObserveOnly;
	if (scenario == Case::UnknownMode) mode = static_cast<Mode>(99);
	NativeWorkContext context;
	if (scenario == Case::Cancel || scenario == Case::RepairCancel) {
		context = NativeWorkContext([fd = fixture.fd()] {
			pollfd p{fd, POLLIN, 0};
			return poll(&p, 1, 0) == 1 && (p.revents & POLLIN);
		});
	}
	// Start the deadline only after the first readable request. Timeout
	// leaves the guest and launcher alive but never sends Confirm.
	if (scenario == Case::Timeout)
		context = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::milliseconds(350));
	if (repairing(scenario) || scenario == Case::MissingAuthority) mode = Mode::RepairClosed;
	if (scenario == Case::RepairDuringReply) mutateIssued = issued.fd();
	int result = service.respondStandards(expected, mode, context, repairing(scenario) ? &record : nullptr);
	if (scenario == Case::RepairDuringReply) {
		check(sentPhases == 2);
		mutateIssued = -1;
	}
	check(record.taken() == (repairing(scenario) && scenario != Case::RepairCancel));
	if (scenario == Case::RepairCancel) {
		check(record.pending() && lastSlot >= 3 && fcntl(lastSlot, F_GETFD) >= 0 && service.replacement() < 0);
		record.discard();
		check(fcntl(lastSlot, F_GETFD) < 0 && errno == EBADF);
		NativeStandardSnapshot replay;
		check(record.take(admit, replay) == -EALREADY);
	}
	if (scenario == Case::Normal) {
		check(!result);
		ready(service.replacement());
		check(!service.respondStandards(binding(child, dserver_exec_startup_admit, 9), Mode::ObserveOnly));
		ready(service.replacement());
		check(!service.respondStandards(binding(child, dserver_exec_startup_admit, 10), Mode::PreserveExisting));
		check(replyAttempts == 6 * 3); // enrollment and five phase replies
		interruptReplies = false;
	} else if (scenario == Case::Observe || scenario == Case::Repair) {
		check(!result && service.initial() >= 0 && service.replacement() >= 0);
	} else {
		switch (scenario) {
			case Case::MissingAuthority: check(result == -EINVAL); break;
			case Case::RepairDuringReply: case Case::Inherited: case Case::Substitute: case Case::RepairFlags: case Case::RepairCloexec:
				check(result == -ESTALE); break;
			case Case::Exited: check(result == -ESRCH); break;
			case Case::Retired: check(result == -EPIPE && retiredStatus == -EPIPE); break;
			case Case::UnknownMode: check(result == -EOPNOTSUPP); break;
			case Case::Cancel: case Case::RepairCancel: check(result == -ECANCELED); break;
			case Case::Timeout: check(result == -ETIMEDOUT); break;
			case Case::Replay: case Case::Reopen: case Case::StatusFlags: case Case::Cloexec:
			case Case::Close: case Case::Open: case Case::NewWorker: check(result == -ESTALE); break;
			default: check(result == -EPROTO); break;
		}
		check(service.initial() < 0 && service.replacement() < 0 && service.status() == -ENOTCONN);
		check(service.respondStandards(admit, Mode::ObserveOnly) == -ENOTCONN);
	}
	reap(server);
}

int main(int argc, char** argv) {
	alarm(15);
	if (argc == 2 && !std::strcmp(argv[1], "--replacement")) {
		check(fcntl(0, F_GETFD) == 0);
		for (int fd : {1, 2}) check(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
		const pid_t pid = getpid();
		check(write(3, &pid, sizeof(pid)) == sizeof(pid));
		char byte;
		check(read(3, &byte, 1) == 0);
		return 0;
	}
	check(argc == 1);
	for (auto scenario : {Case::Normal, Case::WrongAttempt, Case::WrongPhase, Case::ExtraRight,
		Case::Replay, Case::ConfirmFirst, Case::Exited, Case::Retired, Case::UnknownMode, Case::Reopen,
		Case::StatusFlags, Case::Cloexec, Case::Close, Case::Open, Case::WrongConfirm,
		Case::NewWorker, Case::Cancel, Case::Timeout, Case::Observe, Case::Repair,
		Case::Substitute, Case::MissingIssue, Case::MissingAuthority, Case::RepairFlags,
		Case::RepairCloexec, Case::Inherited, Case::RepairCancel, Case::RepairDuringReply}) run(scenario);
}
