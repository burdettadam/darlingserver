// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/supervisor-standard-protocol.hpp>
#include <cstdlib>

using Protocol = DarlingServer::SupervisorStandardProtocol;
static void check(bool condition) { if (!condition) std::abort(); }

int main() {
	Protocol::Binding binding{3, 42, 0x0807060504030201ULL, 9, 9, dserver_exec_startup_confirm, 0};
	Protocol::Request request{};
	check(!Protocol::encode(binding, request));
	// Check against independent wire bytes rather than round-tripping the encoder.
	const unsigned char wire[40] = {
		3,0,0,0,42,0,0,0, 1,2,3,4,5,6,7,8, 9,0,0,0,0,0,0,0,
		9,0,0,0,0,0,0,0, 3,0,0,0,0,0,0,0
	};
	check(!std::memcmp(wire, &request, sizeof(wire)));
	Protocol::Request ordinary{}, issue{};
	auto admit = binding;
	admit.phase = dserver_exec_startup_admit;
	check(Protocol::encode(binding, issue, true) == -EINVAL);
	check(!Protocol::encode(admit, ordinary) && !Protocol::encode(admit, issue, true));
	check(le32toh(ordinary.format) == 3 && le32toh(issue.format) == 16);
	Protocol::Response issued{};
	Protocol::Slots sample{};
	check(!Protocol::encodeResponse(admit, sample, issued, true));
	check(Protocol::decode(ordinary, issued, sample) == -EPROTO);
	check(!Protocol::decode(issue, issued, sample));
	check(!Protocol::encodeResponse(admit, sample, issued));
	check(Protocol::decode(issue, issued, sample) == -EPROTO);
	auto wrong = binding;
	++wrong.attempt;
	check(Protocol::encode(wrong, request) == -EINVAL);
	wrong = binding;
	wrong.phase = dserver_exec_startup_bind;
	check(Protocol::encode(wrong, request) == -EINVAL);
	check(!std::memcmp(wire, &request, sizeof(wire)));

	Protocol::Response reply{request, {}};
	reply.slots[0] = {htole32(1), htole32(1), htole32(O_RDWR), htole32(0600),
		htole64(123), htole64(0x100000002ULL), htole64(3)};
	Protocol::Slots result{};
	check(!Protocol::decode(request, reply, result));
	check(result[0].present && result[0].descriptorFlags == DSERVER_EXEC_STANDARD_CLOEXEC &&
		result[0].statusFlags == O_RDWR && result[0].mode == 0600 &&
		result[0].device == 123 && result[0].inode == 0x100000002ULL &&
		result[0].specialDevice == 3 && !result[1].present && !result[2].present);
	// Each field participates in the service's cross-phase metadata check.
	auto matching = result;
	check(matching == result);
	for (size_t i = 0; i < sizeof(Protocol::Slot); ++i) {
		auto changed = result;
		reinterpret_cast<unsigned char*>(&changed[0])[i] ^= 1;
		check(changed != result);
	}
	Protocol::Response encoded{};
	check(!Protocol::encodeResponse(binding, result, encoded));
	check(!std::memcmp(&encoded, &reply, sizeof(reply)));
	auto invalid = result;
	invalid[2].descriptorFlags = DSERVER_EXEC_STANDARD_CLOEXEC;
	check(Protocol::encodeResponse(binding, invalid, encoded) == -EPROTO);
	check(!std::memcmp(&encoded, &reply, sizeof(reply)));
	check(Protocol::encodeResponse(wrong, result, encoded) == -EINVAL);
	check(!std::memcmp(&encoded, &reply, sizeof(reply)));
	auto refuse = [&](Protocol::Response changed) {
		result[0].inode = 991;
		check(Protocol::decode(request, changed, result) == -EPROTO && result[0].inode == 991);
	};
	for (size_t i = 0; i < sizeof(request); ++i) {
		auto changed = reply;
		reinterpret_cast<unsigned char*>(&changed.echo)[i] ^= 1;
		refuse(changed);
	}
	reply.slots[2].inode = htole64(5);
	refuse(reply); // closed slot carrying metadata
	reply.slots[2].present = htole32(2);
	refuse(reply);
	reply.slots[2].present = htole32(1);
	reply.slots[2].descriptorFlags = htole32(2);
	refuse(reply);
	reply.slots[2].descriptorFlags = 0;
	reply.slots[2].statusFlags = htole32(O_CLOEXEC);
	refuse(reply);
}
