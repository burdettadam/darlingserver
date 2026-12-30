// SPDX-License-Identifier: GPL-3.0-or-later
// The strict installed-selection format and native refusal controls. Positive
// protection/mounting requires the native VM; the capture stub refuses here.
#include <cstdlib>
#include <darlingserver/metadata-parser.hpp>
#include "../../src/startup-composefs-coordinator.cpp"

using namespace DarlingServer;
static unsigned checks, captures;
static void check(bool condition, const char* description) {
	++checks;
	if (!condition) { fprintf(stderr, "FAIL: %s\n", description); std::exit(1); }
	printf("PASS: %s\n", description);
}

namespace DarlingServer {
int StartupComposefsGeneration::captureAndDrop(const char*, const char*, const char*,
	const Filesystem::ComposefsGenerationSelection&, StartupComposefsGeneration&) {
	++captures; return -ENOTSUP;
}
}

static std::string record() {
	return "{\"format\":1,\"kind\":\"darling-composefs-startup-selection\",\"generation_id\":\"" + std::string(32, '1') +
		"\",\"manifest_sha256\":\"" + std::string(64, '2') + "\",\"image_fsverity_sha256\":\"" + std::string(64, '3') +
		"\",\"volume_id\":\"" + std::string(32, '4') + "\",\"helper_sha256\":\"" + std::string(64, '5') +
		"\",\"launcher_uid\":1000,\"launcher_gid\":1001,\"guest_activation\":false}\n";
}

static std::string replaced(std::string bytes, const std::string& before, const std::string& after) {
	size_t at = bytes.find(before);
	if (at == std::string::npos) std::abort();
	bytes.replace(at, before.size(), after);
	return bytes;
}

static std::string reportingRecord() {
	auto bytes = replaced(record(), "\"format\":1", "\"format\":2");
	return replaced(bytes, "\"guest_activation\":false", "\"guest_activation\":false,"
		"\"guest_device\":301,\"guest_stat_source\":\"backing-observation\","
		"\"guest_stat_flags\":0,\"guest_stat_generation\":57");
}

int main() {
	StartupComposefsSelection selected;
	{
		char path[] = "/tmp/darling-selection-XXXXXX";
		FD input(mkstemp(path));
		const auto bytes = record();
		struct stat observed{};
		check(input && write(input.fd(), bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size()) &&
			!fstat(input.fd(), &observed), "prepare selection snapshot");
		check(!StartupComposefsSelection::readInstalled(input.fd(), observed, selected, bytes) &&
			selected.launcherUid == 1000, "match installed record independently of file offset");
		selected.launcherUid = 1234;
		const auto other = replaced(bytes, "1000", "1002");
		check(StartupComposefsSelection::readInstalled(input.fd(), observed, selected, other) == -ESTALE &&
			selected.launcherUid == 1234, "reject divergent valid selection without publishing");
		check(write(input.fd(), " ", 1) == 1 &&
			StartupComposefsSelection::readInstalled(input.fd(), observed, selected) == -ESTALE,
			"reject growth even if the original prefix parses");
		check(!unlink(path) && !fstat(input.fd(), &observed) &&
			StartupComposefsSelection::readInstalled(input.fd(), observed, selected) == -EPERM &&
			selected.launcherUid == 1234, "reject retired selection despite a retained descriptor");
	}
	check(StartupComposefsSelection::parse(record(), selected) == 0 && selected.generation.identifier == std::string(32, '1') &&
		selected.generation.manifestDigest[0] == 0x22 && selected.imageVerityDigest[0] == 0x33 &&
		selected.volume[0] == 0x44 && selected.helperDigest[0] == 0x55 && selected.launcherUid == 1000 && selected.launcherGid == 1001 && !selected.reporting,
		"complete authored record retains policy, image, volume, helper and allowed launcher identity");
	check(selected.matchesLauncher(1000, 1001) && !selected.matchesLauncher(1001, 1001) &&
		!selected.matchesLauncher(1000, 1000) && !StartupComposefsSelection{}.matchesLauncher(0, 0),
		"require both independent launcher IDs to match a nonempty selection");
	check(StartupComposefsSelection::parse(" \n\t" + record() + "\r\n", selected) == 0,
		"bounded JSON whitespace and final newline are accepted");
	for (const auto& mutation : {
		std::pair<std::string, std::string>{"\"format\":1", "\"format\":2"},
		{"\"format\":1", "\"format\":01"}, {"\"format\":1", "\"format\":\"1\""},
		{"startup-selection", "development-selection"}, {"\"guest_activation\":false", "\"guest_activation\":true"},
		{"\"launcher_uid\":1000", "\"launcher_uid\":0"}, {"\"launcher_uid\":1000", "\"launcher_uid\":4294967295"},
		{"\"launcher_gid\":1001", "\"launcher_gid\":-1"}, {"\"launcher_gid\":1001", "\"launcher_gid\":4294967296"},
		{"\"launcher_gid\":1001", "\"launcher_gid\":1001.0"},
		{std::string(32, '1'), std::string(31, '1')}, {std::string(32, '1'), std::string(32, 'A')},
		{std::string(64, '2'), std::string(64, '0')}, {std::string(64, '3'), std::string(64, '0')},
		{std::string(32, '4'), std::string(32, '0')}, {std::string(64, '5'), std::string(64, '0')},
		{std::string(64, '5'), std::string(64, 'G')}, {std::string(32, '4'), std::string(64, '4')},
		{"\"format\":1,", ""}, {"\"format\":1", "\"format\":1,\"format\":1"},
		{"\"format\":1", "\"format\":1,\"f\\u006frmat\":1"},
		{"\"format\":1", "\"format\":1,\"ambient_path\":\"/caller\""},
		{"\"launcher_uid\":1000", "\"launcher_uid\":null"}}) {
		selected.launcherUid = 9876;
		check(StartupComposefsSelection::parse(replaced(record(), mutation.first, mutation.second), selected) == -EINVAL &&
			selected.launcherUid == 9876, "unsupported, incomplete or ambiguous record refuses without changing output");
	}
	for (const std::string& bytes : {std::string(), record() + "{}", record() + std::string(1, '\0')})
		check(StartupComposefsSelection::parse(bytes, selected) == -EINVAL, "empty, trailing or NUL record refuses");
	check(StartupComposefsSelection::parse(record() + std::string(4096, ' '), selected) == -E2BIG,
		"complete record including trailing whitespace obeys fixed byte limit");
	check(StartupComposefsSelection::parse(reportingRecord(), selected) == 0 && selected.reporting &&
		selected.reporting->device == 301 &&
		selected.reporting->policy.source == Filesystem::ReadonlyGuestStatSource::BackingObservation &&
		selected.reporting->policy.flags == 0 && selected.reporting->policy.generation == 57,
		"complete format-2 selection retains the explicit reporting identity and policy");
	for (const auto& mutation : {
		std::pair<std::string, std::string>{"\"format\":2", "\"format\":1"},
		{"\"guest_device\":301", "\"guest_device\":0"},
		{"\"guest_device\":301", "\"guest_device\":2147483648"},
		{"\"guest_device\":301", "\"guest_device\":-1"},
		{"\"guest_device\":301", "\"guest_device\":true"},
		{"\"guest_device\":301", "\"guest_device\":301,\"guest_device\":302"},
		{"\"guest_stat_source\":\"backing-observation\"", "\"guest_stat_source\":\"invented\""},
		{",\"guest_stat_source\":\"backing-observation\"", ""},
		{",\"guest_stat_flags\":0", ""},
		{"\"guest_stat_flags\":0", "\"guest_stat_flags\":4294967296"},
		{"\"guest_stat_generation\":57", "\"guest_stat_generation\":-1"},
		{",\"guest_stat_generation\":57", ""},
		{"\"guest_activation\":false", "\"guest_activation\":true"}}) {
		check(StartupComposefsSelection::parse(replaced(reportingRecord(), mutation.first, mutation.second), selected) == -EINVAL &&
			selected.reporting && selected.reporting->device == 301 && selected.reporting->policy.generation == 57,
			"partial, ambiguous or out-of-range reporting selection leaves prior output unchanged");
	}
	check(StartupComposefsSelection::parse(replaced(reportingRecord(), "\"guest_device\":301", "\"guest_device\":2147483647"), selected) == 0 &&
		selected.reporting && selected.reporting->device == INT32_MAX,
		"positive signed 32-bit device upper bound is explicit");
	check(StartupComposefsSelection::parse(record(), selected) == 0 && !selected.reporting,
		"format 1 stays compatible and does not invent a reporting assignment");
	check(getuid() != 0 && getgid() != 0, "local installed-selection refusals use ordinary native identity");
	Filesystem::Records::Domain domain{selected.volume, {}};
	Filesystem::DeclarationGeneration expected{};
	check(Filesystem::MetadataParsing::decodeHex("9c6797f3bc8155149994eb4c2e540a080a9e2dd2a72b3deeae4125c0b00ec7b0", expected) &&
		!Filesystem::MetadataParsing::composefsKeyGeneration(selected.generation.identifier, selected.generation.manifestDigest,
			selected.imageVerityDigest, selected.volume, domain.generation) && domain.generation == expected,
		"installer and image capture retain the exact Composefs v1 key encoding");
	StartupComposefsRequest request;
	check(request.installedImageDomain(domain) == -EPERM && domain.generation == expected && domain.volume == selected.volume,
		"unopened request cannot supply or overwrite a mount domain");
	int dumpable = prctl(PR_GET_DUMPABLE);
	check(StartupComposefsRequest::installedSelection("/unopened-installation", getuid(), getgid(), {}, request) == -EPERM &&
		!request && prctl(PR_GET_DUMPABLE) == dumpable, "ordinary caller cannot read a protected selector or repair native confinement");
	for (const auto& groups : {std::vector<gid_t>{3, 2}, {2, 2}, {static_cast<gid_t>(-1)}})
		check(StartupComposefsRequest::installedSelection("/unopened-installation", getuid(), getgid(), groups, request) == -EINVAL && !request,
			"noncanonical caller supplementary groups refuse before installation access");
	for (const char* path : {"", "relative", "/", "/install/../selected"})
		check(StartupComposefsRequest::installedSelection(path, getuid(), getgid(), {}, request) == -EINVAL && !request,
			"configured installation path must be absolute and canonical");
	check(StartupComposefsRequest::installedSelection("/unopened-installation", 0, getgid(), {}, request) == -EINVAL && !request,
		"root cannot be selected as final native launcher identity");
	check(StartupComposefsRequest::installedSelection("/unopened-installation", getuid(), 0, {}, request) == -EINVAL && !request,
		"root group cannot be selected as final native launcher identity");
	static_assert(!StartupComposefsRequest::validInvokingIds(static_cast<uid_t>(-1), 1000));
	static_assert(!StartupComposefsRequest::validInvokingIds(1000, static_cast<gid_t>(-1)));
	static_assert(StartupComposefsRequest::validInvokingIds(1000, 1000));
	char name[] = "/tmp/darling-selection-digest.XXXXXX";
	FD file(mkstemp(name));
	check(file.fd() >= 0 && write(file.fd(), "abc", 3) == 3, "create bounded native helper hash input");
	Filesystem::DeclarationGeneration digest{};
	check(Filesystem::MetadataParsing::decodeDigest("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", digest) &&
		helperDigestMatches(file.fd(), digest) == 0, "held-descriptor hash matches published SHA-256 abc vector");
	check(pwrite(file.fd(), "abd", 3, 0) == 3 && helperDigestMatches(file.fd(), digest) == -ESTALE,
		"different helper bytes cannot satisfy authored helper identity");
	check(ftruncate(file.fd(), 0) == 0 && ftruncate(file.fd(), 65537) == 0 &&
		Filesystem::MetadataParsing::decodeDigest("3266304f31be278d06c3bd3eb9aa3e00c59bedec0a890de466568b0b90b0e01f", digest) &&
		helperDigestMatches(file.fd(), digest) == 0 && lseek(file.fd(), 0, SEEK_CUR) == 3,
		"hash a full helper block and final byte without moving the file offset");
	check(pwrite(file.fd(), "x", 1, 65536) == 1 && helperDigestMatches(file.fd(), digest) == -ESTALE,
		"the final partial block is part of the helper identity");
	check(unlink(name) == 0 && !captures, "local controls retire input and never manufacture captured authority");
	printf("%u installed selection checks passed\n", checks);
}
