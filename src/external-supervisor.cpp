// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/external-supervisor.hpp>
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/native-standard-inspection.hpp>
#include <darlingserver/native-standard-metadata.hpp>
#include <darlingserver/supervisor-endpoint.hpp>
#include <darlingserver/supervisor-transport.hpp>
#include <sys/stat.h>

namespace DarlingServer {
int ExternalSupervisor::validateLaunch() const {
	if (!validEnrollment(_expected) ||
		_launcher.pid <= 0 || _launcher.pid == _expected.nativeProcess ||
		_launcher.pid == getpid() || _expected.nativeProcess == getpid()) return -EINVAL;
	return 0;
}

int ExternalSupervisor::status() const {
	if (!_spent) {
		if (int error = validateLaunch()) return error;
		return ExecNativeObservers::inspectLaunch(_parent.fd(), _launcher.pid, _child.fd(), _expected.nativeProcess);
	}
	if (_replacement.fd() < 0) return -ENOTCONN;
	return ExecNativeObservers::inspectSession(_parent.fd(), _launcher.pid, _child.fd(), _expected.nativeProcess);
}

namespace {
int serviceStatus(NativeWorkOutcome result) {
	if (result.stop == NativeWorkStop::Cancelled) return -ECANCELED;
	if (result.stop == NativeWorkStop::TimedOut) return -ETIMEDOUT;
	return result.error;
}
}

int ExternalSupervisor::awaitInput(int fd, const NativeWorkContext& budget) const {
	if (fd < 0) return -EBADF;
	return serviceStatus(SupervisorTransport::waitCapture(budget, fd, _child.fd(), _parent.fd(), POLLIN));
}

int ExternalSupervisor::acceptEnrollment(int listener, const NativeWorkContext& context) {
	if (_spent) return -EALREADY;
	const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + SupervisorTransport::timeout);
	if (int error = status()) return retire(error);
	if (int error = awaitInput(listener, budget)) return retire(error);
	FD connection;
	if (int error = SupervisorEndpoint::acceptReady(listener, connection)) return retire(error);
	return enroll(std::move(connection), budget);
}

int ExternalSupervisor::enroll(FD connection, const NativeWorkContext& context) {
	if (_spent) return -EALREADY;
	_spent = true;
	const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + SupervisorTransport::timeout);
	if (int error = validateLaunch()) return error;
	ExecNativeObservers::PairObservation evidence;
	if (int error = evidence.begin(_parent.fd(), _launcher.pid, _child.fd(), _expected.nativeProcess,
		ExecNativeObservers::ThreadPolicy::Single)) return error;
	int socket = connection.fd();
	if (int error = validateCaptureChannel(socket, _launcher)) return error;
	if (int error = awaitInput(socket, budget)) return error;

	SupervisorEnrollment request{};
	FD received, extra;
	if (int error = receiveSupervisorPacket(socket, _launcher, &request, sizeof(request), 1, received, extra))
		return error;
	if (std::memcmp(&_expected, &request, sizeof(request))) return -ESTALE;
	int pid;
	if (int error = ExecNativeObservers::lifetimePid(received.fd(), pid)) return error;
	struct stat pinned{}, offered{};
	if (fstat(_child.fd(), &pinned) || fstat(received.fd(), &offered)) return -errno;
	if (pid != _expected.nativeProcess || pinned.st_dev != offered.st_dev ||
		pinned.st_ino != offered.st_ino) return -ESTALE;

	FD local[2], remote[2];
	int channels[2];
	for (unsigned i = 0; i < 2; ++i) {
		int pair[2];
		if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) return -errno;
		local[i] = FD(pair[0]);
		remote[i] = FD(pair[1]);
		channels[i] = pair[1];
		int enable = 1;
		if (setsockopt(pair[0], SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable))) return -errno;
	}
	if (int error = evidence.finish()) return error;
	if (int error = serviceStatus(budget.checkpoint())) return error;
	if (int error = sendSupervisorPacket(socket, &request, sizeof(request), channels, 2)) return error;
	_initial = std::move(local[0]);
	_replacement = std::move(local[1]);
	return 0;
}

namespace {
using Protocol = SupervisorStandardProtocol;

// pidfd_getfd gives the duplicate its own CLOEXEC bit. Read the original
// slot's bit from the kernel and cross-check its open-description flags.
int remoteFlags(pid_t child, unsigned slot, int status, uint32_t& alias) noexcept {
	char path[64], data[8192];
	std::snprintf(path, sizeof(path), "/proc/%d/fdinfo/%u", child, slot);
	std::string_view record;
	if (int error = ExecNativeObservers::readRecord(path, data, sizeof(data), record)) return error;
	int flags;
	if (int error = ExecNativeObservers::field(record, "flags:", flags, 8)) return error;
	if ((flags & ~O_CLOEXEC) != status) return -ESTALE;
	alias = (flags & O_CLOEXEC) ? DSERVER_EXEC_STANDARD_CLOEXEC : 0;
	return 0;
}

// Keep the first sample alive through comparison. Matching observations
// constrain a receipt but cannot prove exclusive access between samples.
int observe(int lifetime, pid_t child, Protocol::Slots& slots) {
	NativeStandardSnapshot first, last;
	if (int error = NativeStandardInspection::sample(lifetime, first)) return error;
	for (unsigned index = 0; index < slots.size(); ++index) {
		const int fd = first.slots[index].fd();
		if (fd < 0) continue;
		uint32_t alias = 0;
		if (int error = remoteFlags(child, index, first.flags[index], alias)) return error;
		NativeStandardMetadata metadata;
		if (int error = NativeStandardMetadata::read(fd, alias, metadata)) return error;
		if (first.flags[index] != metadata.statusFlags) return -ESTALE;
		slots[index] = {1, alias, static_cast<uint32_t>(metadata.statusFlags), metadata.mode,
			metadata.device, metadata.inode, metadata.specialDevice};
	}
	if (int error = NativeStandardInspection::sample(lifetime, last)) return error;
	if (int error = first.compare(last)) return error;
	for (unsigned index = 0; index < slots.size(); ++index) {
		if (!slots[index].present) continue;
		uint32_t alias = 0;
		if (int error = remoteFlags(child, index, last.flags[index], alias)) return error;
		if (alias != slots[index].descriptorFlags) return -ESTALE;
	}
	return 0;
}
}

int ExternalSupervisor::retire(int error) {
	_spent = true;
	_initial = {};
	_replacement = {};
	return error;
}

int ExternalSupervisor::respondStandards(const Protocol::Binding& expected) {
	if (_replacement.fd() < 0) return -ENOTCONN;
	ExecNativeObservers::PairObservation evidence;
	if (int error = evidence.begin(_parent.fd(), _launcher.pid, _child.fd(), _expected.nativeProcess))
		return retire(error);
	Protocol::Request encoded{};
	if (int error = Protocol::encode(expected, encoded)) return retire(error);
	if (expected.nativeProcess != _expected.nativeProcess ||
		(_last.imageSequence && expected.processIdentity != _last.processIdentity)) return retire(-ESTALE);
	if (expected.phase == dserver_exec_startup_admit) {
		if (expected.imageSequence <= _last.imageSequence) return retire(-ESTALE);
	} else if (_last.phase != dserver_exec_startup_admit ||
		_last.imageSequence != expected.imageSequence) return retire(-EPROTO);

	Protocol::Request packet{};
	FD first, second;
	int error = receiveSupervisorPacket(_replacement.fd(), _launcher, &packet, sizeof(packet),
		0, first, second);
	// A premature readiness notification consumes no request. Every failure
	// after dequeue poisons this session, including uncertain delivery.
	if (error == -EINTR || error == -EAGAIN || error == -EWOULDBLOCK) return error;
	if (error) return retire(error);
	if (std::memcmp(&packet, &encoded, sizeof(packet))) return retire(-EPROTO);
	Protocol::Slots slots{};
	if (int failure = observe(_child.fd(), _expected.nativeProcess, slots)) return retire(failure);
	Protocol::Response response{};
	if (int failure = Protocol::encodeResponse(expected, slots, response)) return retire(failure);
	if (int failure = evidence.finish()) return retire(failure);
	if (int failure = sendSupervisorPacket(_replacement.fd(), &response, sizeof(response))) return retire(failure);
	_last = expected;
	return 0;
}
}
