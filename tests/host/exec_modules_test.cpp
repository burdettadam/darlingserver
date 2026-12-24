// SPDX-License-Identifier: GPL-3.0-or-later
// Component checks only. Never install a binary or alter any process IDs.
#include <darlingserver/exec-admission.hpp>
#include <darlingserver/exec-routing.hpp>
#include <darlingserver/exec-standard-descriptors.hpp>
#include <darlingserver/process-lifetime.hpp>
#include <cstdio>
#include <cstring>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace DarlingServer;
using Policy = Filesystem::ExecutablePrivilegePolicy;
using Metadata = Filesystem::Records::Metadata;
using Kind = Filesystem::Records::Kind;
using namespace ExecRouting;
#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "%s:%d: %s\n", __func__, __LINE__, #x); return false; } } while (0)

class DarlingServer::StartupFilesystemIdentity {};
static const Metadata image{Kind::Regular, 501, 20, 0755, 1};
static const dtape_exec_credential_plan_t plan{{501,501,501,20,20,20},501,20,0755,
	dtape_exec_credential_policy_ordinary,false};

static bool routing() {
	Identity root = std::make_shared<StartupFilesystemIdentity>(), none;
	Identity other = std::make_shared<StartupFilesystemIdentity>();
	Identity borrowed(other, root.get()), alias(root, other.get());
	CHECK(!sameIdentity(none, none) && !sameIdentity(root, borrowed) && !sameIdentity(root, alias));
	CHECK(sameIdentity(root, Identity(root)));
	Peer peer = Peer::DevelopmentStat;
	CHECK(checkout(Source::Empty, true, 3, peer) == -ENXIO);
	CHECK(checkout(Source::Legacy, false, 3, peer) == -EINVAL);
	CHECK(checkout(Source::Legacy, true, -2, peer) == -EINVAL);
	CHECK(checkout(Source::Composefs, true, -1, peer) == -EOPNOTSUPP);
	CHECK(checkout(Source::Composefs, false, -1, peer) == -EOPNOTSUPP);
	CHECK(peer == Peer::DevelopmentStat);
	CHECK(!checkout(Source::Legacy, false, -1, peer) && peer == Peer::Native);
	CHECK(!checkout(Source::Legacy, true, 3, peer) && peer == Peer::Native);
	CHECK(!checkout(Source::Composefs, true, 3, peer) && peer == Peer::Managed);
	for (unsigned mask = 0; mask < 32; ++mask) {
		Session session{bool(mask & 1), bool(mask & 2), bool(mask & 4), bool(mask & 8), bool(mask & 16)};
		CHECK(session.status() == (mask == 31 ? 0 : -EOPNOTSUPP));
	}
	peer = Peer::DevelopmentStat;
	CHECK(select(Source::Empty, none, nullptr, false, false, peer) == -ENXIO && peer == Peer::DevelopmentStat);
	CHECK(!select(Source::Legacy, none, nullptr, false, false, peer) && peer == Peer::Native);
	CHECK(select(Source::Legacy, none, nullptr, false, true, peer) == -EOPNOTSUPP);
	CHECK(!select(Source::Legacy, none, &none, true, true, peer) && peer == Peer::DevelopmentStat);
	CHECK(select(Source::Legacy, none, &root, true, true, peer) == -EOPNOTSUPP);
	CHECK(select(Source::Composefs, root, nullptr, false, false, peer) == -ENXIO);
	CHECK(select(Source::Composefs, root, &borrowed, false, true, peer) == -EOPNOTSUPP);
	CHECK(select(Source::Composefs, root, &other, false, true, peer) == -EOPNOTSUPP);
	CHECK(peer == Peer::DevelopmentStat);
	CHECK(!select(Source::Composefs, root, &root, false, true, peer) && peer == Peer::Managed);
	return true;
}

static bool authority() {
	auto check = [](const Metadata& m) {
		return ExecImageAuthority::executableCandidateStatus(Policy::OrdinaryOnly, m, plan);
	};
	CHECK(!check(image));
	auto m = image; m.uid++;
	CHECK(check(m) == -ESTALE);
	m = image; m.mode = 0644;
	CHECK(check(m) == -EACCES);
	m = image; m.kind = Kind::Symlink;
	CHECK(check(m) == -EINVAL);
	m = image; m.mode |= 04000;
	CHECK(check(m) == -EOPNOTSUPP);
	return true;
}

static bool lifetime() {
	CHECK(processLifetimeStatus(-1) == -ESRCH);
	CHECK(processLifetimeStatus(-1, MissingLifetime::InvalidDescriptor) == -EBADF);
	int barrier[2];
	CHECK(!pipe(barrier));
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child) {
		close(barrier[1]);
		char byte;
		while (read(barrier[0], &byte, 1) < 0 && errno == EINTR) {}
		_exit(0);
	}
	close(barrier[0]);
	int pidfd = syscall(SYS_pidfd_open, child, 0);
	int live = processLifetimeStatus(pidfd);
	close(barrier[1]);
	int status = 0;
	while (waitpid(child, &status, 0) < 0) CHECK(errno == EINTR);
	CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
	CHECK(pidfd >= 0 && !live);
	CHECK(processLifetimeStatus(pidfd) == -ESRCH);
	CHECK(processLifetimeStatus(pidfd) == -ESRCH);
	close(pidfd);
	return true;
}

static bool descriptors() {
	using D = Filesystem::ExecStandardDescriptors;
	D::Observation local{};
	SupervisorStandardObservation::Slots remote{};
	CHECK(D::matchesSupervisor(local, remote));
	for (size_t i = 0; i < remote.size(); ++i) {
		remote[i].present = 1;
		CHECK(!D::matchesSupervisor(local, remote));
		local.slots[i].open = true;
		CHECK(D::matchesSupervisor(local, remote));
		remote[i].inode = UINT64_C(1) << 40;
		CHECK(!D::matchesSupervisor(local, remote));
		remote[i].inode = 0;
		remote[i].present = 2;
		CHECK(!D::matchesSupervisor(local, remote));
		remote[i].present = 1;
	}
	return true;
}

static bool observers() {
	using namespace ExecObservers;
	CHECK(!permitsAttach(std::nullopt) && permitsAttach(plan));
	auto candidate = plan; candidate.policy = dtape_exec_credential_policy_trusted_set_id;
	CHECK(!permitsAttach(candidate));
	CHECK(tracerStatus(Requirement::ResetBeforeCredentials, true) == -EPERM);
	CHECK(retirementStatus(candidate.policy, false) == -EPROTO);
	CHECK(!retirementStatus(candidate.policy, true));
	return true;
}

static bool credentials() {
	CHECK(ExecCredentials::validPlanInputs(plan));
	auto stale = plan; ++stale.before.saved_gid;
	CHECK(!ExecCredentials::sameCredentials(plan, stale));
	stale = plan; stale.before_tainted = true;
	CHECK(!ExecCredentials::sameCredentials(plan, stale));
	stale = plan; stale.before.real_uid = UINT32_MAX;
	CHECK(!ExecCredentials::validPlanInputs(stale));
	return true;
}

static bool coordinator() {
	auto selected = ExecAdmission::prepareForImage(7, 3, Policy::OrdinaryOnly, image, plan);
	CHECK(selected && !selected->status(7, 3, plan, selected->disposition()));
	CHECK(selected->status(7, 4, plan, selected->disposition()) == -ESTALE);
	CHECK(selected->status(8, 3, plan, selected->disposition()) == -ESTALE);
	auto candidate = plan; candidate.policy = dtape_exec_credential_policy_trusted_set_id;
	auto m = image; m.mode |= 04000; candidate.executable_mode = m.mode;
	auto restricted = ExecAdmission::prepareForImage(7, 3, Policy::RestrictedCandidate, m, candidate);
	CHECK(restricted && restricted->status(7, 3, candidate, restricted->disposition()) == -EOPNOTSUPP);
	return true;
}

int main(int argc, char** argv) {
	const struct { const char* name; bool (*test)(); } cases[] = {
		{"routing", routing}, {"authority", authority}, {"lifetime", lifetime},
		{"descriptors", descriptors}, {"observers", observers}, {"credentials", credentials},
		{"coordinator", coordinator}
	};
	for (const auto& row : cases) if (argc == 2 && !std::strcmp(argv[1], row.name)) {
		if (!row.test()) return 1;
		std::printf("PASS exec module %s\n", row.name);
		return 0;
	}
	return 64;
}
