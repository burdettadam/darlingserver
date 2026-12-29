// SPDX-License-Identifier: GPL-3.0-or-later
// Test-only adapter for an ordinary, non-set-ID CLI in the isolated VM.
#include <darlingserver/supervisor-channel.hpp>
#include <darlingserver/native-pidfd.hpp>
#include <darlingserver/supervisor-installation.hpp>
#include <memory>
#include "refusal.h"

using namespace DarlingServer;

namespace {
// Private refusal fixture only. A connected socket is not a request.
// Match the sender to the pinned connector before consulting policy.
int receiveRefusalProbe(int channel, const ucred& peer) {
	char probe = 0;
	std::array<FD, 1> none;
	if (int error = receiveSupervisorPacketN(channel, peer, &probe, sizeof(probe), 0, none))
		return error;
	return probe == 'R' ? 0 : -EPROTO;
}

int check(sd_bus* bus, int pin, const char* action) {
	sd_bus_message* reply = nullptr;
	sd_bus_error error = SD_BUS_ERROR_NULL;
	// The fixture's real UID is fixed independently of the connection.
	// Supply the kernel handle only. Never reopen a numeric PID.
	int status = sd_bus_call_method(bus, CHECK_AUTHORITY, &error, &reply,
		"(sa{sv})sa{ss}us", "unix-process", 2, "pidfd", "h", pin,
		"uid", "i", 1000, action, 0, 0U, "");
	return refusal_result(status, reply, &error);
}
}

// Zero means that both refusals were observed. There is no launch path.
extern "C" int check_peer_refusals(int channel) {
	ucred peer{};
	if (int error = readChannelPeer(channel, peer)) return error;
	if (peer.uid != 1000 || peer.gid != 1000) return -EPERM;
	FD pin;
	if (int error = SupervisorTransport::pinExpectedChannelPeer(channel, peer, pin)) return error;
	if (int error = SupervisorTransport::channelShutdownStatus(channel)) return error;
	if (int error = receiveRefusalProbe(channel, peer)) return error;
	std::unique_ptr<const SupervisorInstallation> installation;
	if (int error = SupervisorInstallation::load(installation)) return error;
	const auto live = [&]() {
		if (int error = SupervisorTransport::channelShutdownStatus(channel)) return error;
		NativePidfd::Info current{};
		if (int error = NativePidfd::readInfo(pin.fd(), NativePidfd::pidMask | NativePidfd::credsMask, current))
			return error;
		if (int error = NativePidfd::checkOrdinaryIds(current, peer.pid, peer.uid, peer.gid)) return error;
		if (!installation->selection.matchesLauncher(current.ruid, current.rgid)) return -EPERM;
		return processLifetimeStatus(pin.fd());
	};
	if (int error = live()) return error;
	sd_bus* connection = nullptr;
	int status = sd_bus_open_system(&connection);
	if (status < 0) return status;
	std::unique_ptr<sd_bus, decltype(&sd_bus_unref)> bus(connection, sd_bus_unref);
	if (int error = sd_bus_set_method_call_timeout(bus.get(), 3000000); error < 0) return error;
	if (int error = live()) return error;
	if (check(bus.get(), pin.fd(), "org.darlinghq.fixture.no") != DENIED) return -EPROTO;
	if (int error = live()) return error;
	if (check(bus.get(), pin.fd(), "org.darlinghq.fixture.auth_admin") != CHALLENGE) return -EPROTO;
	return live();
}
