// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/supervisor-issued-standards.hpp>
#include <darlingserver/supervisor-record.hpp>
#include <cstdlib>

using Protocol = DarlingServer::SupervisorStandardProtocol;
static void check(bool condition) { if (!condition) std::abort(); }

int main() {
	using DarlingServer::SupervisorRecord::matchCommand;
	constexpr char legacy[] = "mldr!/usr/libexec/darling/usr/libexec/darling/vchroot\0vchroot\0/var/lib/darling-owner/prefix\0/usr/bin/id\0-u";
	constexpr char initial[] = "mldr!/usr/libexec/darling/usr/libexec/darling/vchroot\0vchroot\0--managed-root\0/var/lib/darling-owner/prefix\0/usr/bin/id\0-u";
	constexpr char replacement[] = "/usr/libexec/darling/usr/libexec/darling/mldr!/usr/bin/id\0/usr/bin/id\0-u";
	constexpr auto command = "/usr/bin/id -u";
	check(!matchCommand({initial, sizeof(initial)}, command, false));
	check(matchCommand({legacy, sizeof(legacy)}, command, false) == -ESTALE);
	std::string wrongRoot(initial, sizeof(initial));
	wrongRoot[wrongRoot.find("/prefix") + 1] = 'x';
	check(matchCommand(wrongRoot, command, false) == -ESTALE);
	const std::string_view exact(replacement, sizeof(replacement));
	check(!matchCommand(exact, command, true));
	check(matchCommand(exact, command, false) == -ESTALE);
	check(matchCommand(exact.substr(0, exact.size() - 1), command, true) == -ESTALE);
	check(matchCommand(exact, "/usr/bin/id", true) == -ESTALE);
	check(matchCommand(exact, "/usr/bin/id -g", true) == -ESTALE);
	auto altered = std::string(exact);
	altered[altered.find('!') + 1] = '.';
	check(matchCommand(altered, command, true) == -ESTALE);
	using Issued = DarlingServer::SupervisorIssuedStandards;
	const Protocol::Binding first{3, 42, 8, 1, 1, dserver_exec_startup_admit, 0};
	Issued::Frame finalRequest{}, finalReply{}, done{}, finalRepair{};
	check(!Issued::preservedStop(first, 7, true, finalRequest, finalReply));
	check(le32toh(finalRequest.format) == 22 && le32toh(finalReply.format) == 23);
	check(!Issued::finalized(first, true, 7, done) && le32toh(done.format) == 24);
	check(!Issued::finalized(first, false, 7, finalRepair) && le32toh(finalRepair.format) == 25);
	check(Issued::finalized(first, false, 3, finalRepair) == -EINVAL);
	check(Issued::finalized(first, true, 8, done) == -EINVAL);
	Protocol::Command image{123, {7}, 0, 0, 04755};
	Issued::CredentialReply held{}, published{};
	check(!Issued::credentialReply(first, image, 501, 20, false, held));
	check(!Issued::credentialReply(first, image, 501, 20, true, published));
	check(le32toh(held.stop.format) == 18 && le32toh(published.stop.format) == 19);
	check(le32toh(held.uid) == 501 && le32toh(held.gid) == 20 &&
		le64toh(held.image.size) == 123 && held.image.digest == image.digest &&
		le32toh(held.image.mode) == 04755 && le32toh(held.stop.openMask) == 7);
	check(!Issued::heldCredentialStatus(held, first, image, 501, 20));
	check(Issued::heldCredentialStatus(held, first, image, 501, 20, true) == -ESTALE);
	auto terminal = held;
	terminal.stop.format = htole32(Issued::terminalHold);
	check(!Issued::heldCredentialStatus(terminal, first, image, 501, 20, true));
	auto single = held;
	single.stop.format = htole32(Issued::singleHold);
	check(!Issued::singleCredentialStatus(single, first, image, 501, 20));
	check(Issued::singleCredentialStatus(single, first, image, 502, 20) == -ESTALE);
	check(Issued::heldCredentialStatus(single, first, image, 501, 20, true) == -ESTALE);
	check(Issued::heldCredentialStatus(single, first, image, 501, 20) == -ESTALE);
	for (auto format : {18u, 19u, Issued::terminalHold, Issued::terminalPublication,
			Issued::singleRequest, Issued::singlePublication, Issued::singleReceipt, Issued::singleFinal}) {
		single.stop.format = htole32(format);
		check(Issued::singleCredentialStatus(single, first, image, 501, 20) == -ESTALE);
	}
	check(Issued::heldCredentialStatus(terminal, first, image, 501, 20) == -ESTALE);
	check(Issued::heldCredentialStatus(terminal, first, image, 502, 20, true) == -ESTALE);
	check(Issued::heldCredentialStatus(published, first, image, 501, 20) == -ESTALE);
	check(Issued::heldCredentialStatus(held, first, image, 502, 20) == -ESTALE);
	check(Issued::heldCredentialStatus(held, first, image, 501, 21) == -ESTALE);
	auto other = first;
	++other.processIdentity;
	check(Issued::heldCredentialStatus(held, other, image, 501, 20) == -ESTALE);
	auto changed = image;
	++changed.digest[0];
	check(Issued::heldCredentialStatus(held, first, changed, 501, 20) == -ESTALE);
	published.stop.format = held.stop.format;
	check(!std::memcmp(&held, &published, sizeof(held)));
	auto later = first;
	later.attempt = later.imageSequence = 2;
	check(Issued::credentialReply(later, image, 501, 20, false, held) == -EINVAL);
	check(Issued::credentialReply(first, image, 0, 20, false, held) == -EINVAL);
	check(Issued::credentialReply(first, image, 501, UINT32_MAX, false, held) == -EINVAL);
	image.mode = 0755;
	check(Issued::credentialReply(first, image, 501, 20, false, held) == -EINVAL);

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
