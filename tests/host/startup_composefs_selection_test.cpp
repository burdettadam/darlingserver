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

int main() {
	StartupComposefsSelection selected;
	check(StartupComposefsSelection::parse(record(), selected) == 0 && selected.generation.identifier == std::string(32, '1') &&
		selected.generation.manifestDigest[0] == 0x22 && selected.imageVerityDigest[0] == 0x33 &&
		selected.volume[0] == 0x44 && selected.helperDigest[0] == 0x55 && selected.launcherUid == 1000 && selected.launcherGid == 1001,
		"complete authored record retains policy, image, volume, helper and allowed launcher identity");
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
	check(getuid() != 0 && getgid() != 0, "local installed-selection refusals use ordinary native identity");
	StartupComposefsRequest request;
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
	char name[] = "/tmp/darling-selection-digest.XXXXXX";
	FD file(mkstemp(name));
	check(file.fd() >= 0 && write(file.fd(), "abc", 3) == 3, "create bounded native helper hash input");
	Filesystem::DeclarationGeneration digest{};
	check(Filesystem::MetadataParsing::decodeDigest("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", digest) &&
		helperDigestMatches(file.fd(), digest) == 0, "held-descriptor hash matches published SHA-256 abc vector");
	check(pwrite(file.fd(), "abd", 3, 0) == 3 && helperDigestMatches(file.fd(), digest) == -ESTALE,
		"different helper bytes cannot satisfy authored helper identity");
	check(unlink(name) == 0 && !captures, "local controls retire input and never manufacture captured authority");
	printf("%u installed selection checks passed\n", checks);
}
