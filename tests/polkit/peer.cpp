// SPDX-License-Identifier: GPL-3.0-or-later
// Test-only adapter for an ordinary, non-set-ID CLI in the isolated VM.
#include <darlingserver/supervisor-policy.hpp>
#include <darlingserver/supervisor-installation.hpp>
#include <memory>
#include "refusal.h"

using namespace DarlingServer;

// Zero means that both refusals were observed. There is no launch path.
static int checkRefusals(int channel, char marker) {
	ucred peer{};
	if (int error = readChannelPeer(channel, peer)) return error;
	if (peer.uid != 1000 || peer.gid != 1000) return -EPERM;
	SupervisorTransport::RequestLifetime request;
	if (int error = request.retain(channel, peer, SupervisorTransport::RequestLifetime::Check::OrdinaryIds)) return error;
	if (int error = request.receiveOrdinaryMarker(marker)) return error;
	std::unique_ptr<const SupervisorSelection> installation;
	if (int error = loadSupervisorInstallation(installation)) return error;
	// Both the verified selection and the pinned connector IDs are immutable.
	if (!installation->selection.matchesLauncher(peer.uid, peer.gid)) return -EPERM;
	if (int error = request.status()) return error;
	sd_bus* connection = nullptr;
	int status = sd_bus_open_system(&connection);
	if (status < 0) return status;
	std::unique_ptr<sd_bus, decltype(&sd_bus_unref)> bus(connection, sd_bus_unref);
	auto check = [&](const char* action, int expected) {
		SupervisorPolicy::Reply reply(nullptr, sd_bus_message_unref);
		if (int error = SupervisorPolicy::query(bus.get(), request, installation->selection, action, reply))
			return error;
		sd_bus_error error = SD_BUS_ERROR_NULL;
		const int result = refusal_result(0, reply.release(), &error);
		if (result < 0) return result;
		return result == expected ? 0 : -EPROTO;
	};
	if (int error = check("org.darlinghq.fixture.no", DENIED)) return error;
	if (int error = check("org.darlinghq.fixture.auth_admin", CHALLENGE)) return error;
	return request.status();
}

extern "C" int check_peer_refusals(int channel) {
	return checkRefusals(channel, 'R');
}

extern "C" int check_start_refusals(int channel) {
	return checkRefusals(channel, SupervisorTransport::RequestLifetime::startMarker);
}
