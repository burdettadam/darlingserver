// Real reservation/completion sources, native pipe/eventfd/poll and threads.
// Process storage is an opaque identity fixture, not a model of native lineage
// or guest credentials. No guest registration or fork ordering is exercised.
#include <darlingserver/fork-reservation.hpp>
#include <darlingserver/process.hpp>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <fcntl.h>
#include <new>
#include <poll.h>
#include <stdexcept>
#include <thread>
#include <type_traits>
#include <unistd.h>

using namespace DarlingServer;
using Phase = ForkReservation::Phase;
using Result = ForkReservation::ConsumeResult;
using Issuer = std::shared_ptr<Process>;
static int checks, failures;
#define CHECK(c, text) do { bool ok = (c); ++checks; std::printf("%s %s\n", ok ? "PASS" : "FAIL", text); if (!ok) ++failures; } while (0)

// Fail each real factory allocation in turn. Disabled outside that bounded
// section; this changes no production allocator or implementation path.
static std::atomic<int> allocationBudget{-1};
void* operator new(std::size_t size) {
	int budget = allocationBudget.load();
	if (budget >= 0 && allocationBudget.fetch_sub(1) == 0) throw std::bad_alloc();
	if (void* storage = std::malloc(size ? size : 1)) return storage;
	throw std::bad_alloc();
}
void operator delete(void* storage) noexcept { std::free(storage); }
void operator delete(void* storage, std::size_t) noexcept { std::free(storage); }

static std::shared_ptr<const ForkCredentials> snapshot(const Issuer& issuer) {
	dtape_fork_credentials_t values = {{501, 0, 0, 20, 80, 80}, {0, 80}, {501, 0, 80, 501, 20, 15, 77, 88}};
	return std::make_shared<const ForkCredentials>(ForkCredentials{values, {20, 80}, true, {}, issuer});
}

static bool ready(const std::shared_ptr<FD>& descriptor) {
	if (!descriptor) return false;
	struct pollfd event = {descriptor->fd(), POLLIN, 0};
	int result;
	do { result = poll(&event, 1, 0); } while (result < 0 && errno == EINTR);
	if (result < 0 || (event.revents & (POLLERR | POLLHUP | POLLNVAL))) throw std::runtime_error("poll completion");
	return result == 1 && (event.revents & POLLIN);
}

static unsigned descriptors() {
	DIR* directory = opendir("/proc/self/fd");
	if (!directory) throw std::runtime_error("open descriptor inventory");
	unsigned count = 0;
	while (auto entry = readdir(directory)) {
		if (entry->d_name[0] != '.') ++count;
	}
	closedir(directory);
	return count;
}

static void moveHandle(ForkReservation::Completion& destination, ForkReservation::Completion& source) {
	destination = std::move(source);
}

static void identityAndInstallation() {
	auto child = std::make_shared<Process>();
	auto issuer = std::make_shared<Process>();
	auto other = std::make_shared<Process>();
	FD writer, unrelatedWriter;
	auto reservation = ForkReservation::create(snapshot(issuer), writer);
	auto unrelated = ForkReservation::create(snapshot(other), unrelatedWriter);
	auto notification = reservation->completionDescriptor(issuer);
	auto status = reservation->completionStatus(issuer);
	CHECK(status && status->phase == Phase::Pending && status->child == 0 && !status->installedAndNotified() && !ready(notification),
		"a new operation is pending, unbound and unsignalled");
	CHECK(notification && (fcntl(notification->fd(), F_GETFD) & FD_CLOEXEC) &&
		(fcntl(notification->fd(), F_GETFL) & O_NONBLOCK), "completion notification is nonblocking and closes on exec");
	CHECK(!reservation->completionStatus(other) && !reservation->completionDescriptor(other) &&
		!reservation->completionStatus({}) && !reservation->completionDescriptor({}), "another Process or no Process cannot observe issuer completion");
	Issuer sameAddressDifferentOwner(issuer.get(), [](Process*) {});
	CHECK(!reservation->completionStatus(sameAddressDifferentOwner) && !reservation->completionDescriptor(sameAddressDifferentOwner),
		"an equal Process address with different ownership is not the issuer");
	Issuer sameOwner = issuer;
	CHECK(reservation->completionStatus(sameOwner).has_value(), "a retained reference to the exact issuer can observe completion");
	auto rejected = reservation->consume(unrelatedWriter.fd(), 41, false, child);
	CHECK(rejected.result == Result::InvalidDescriptor && rejected.completion.installed() == -EALREADY && !ready(notification),
		"a rejected descriptor receives no installation handle or completion signal");
	CHECK(reservation->consume(writer.fd(), 41, false, {}).result == Result::InvalidProcess &&
		reservation->consume(writer.fd(), 41, false, issuer).result == Result::InvalidProcess &&
		reservation->completionStatus(issuer)->phase == Phase::Pending,
		"missing child or issuer itself cannot spend a pending reservation");
	auto consumed = reservation->consume(writer.fd(), 41, false, child);
	std::shared_ptr<Process> wrongOwner(child.get(), [](Process*) {});
	std::shared_ptr<Process> wrongAddress(child, other.get());
	CHECK(Process::consumeForkInstallationForFixture(consumed.completion, 41, wrongOwner) == -ESRCH &&
		Process::consumeForkInstallationForFixture(consumed.completion, 41, wrongAddress) == -ESRCH &&
		Process::consumeForkInstallationForFixture(consumed.completion, 42, child) == -ESRCH,
		"the same address, shared ownership or PID alone cannot take a pending installation");
	CHECK(Process::consumeForkInstallationForFixture(consumed.completion, 41, child, other) == -ESRCH,
		"recipient substitution after preparation also fails at commit");
	status = reservation->completionStatus(issuer);
	CHECK(consumed.result == Result::Success && consumed.credentials && status && status->phase == Phase::Installing &&
		status->child == 41 && !status->installedAndNotified() && !ready(notification), "consumption spends authority but does not claim installed child state");
	CHECK(consumed.credentials && consumed.credentials->values.ids.saved_uid == 0 && consumed.credentials->groups == std::vector<uint32_t>({20, 80}),
		"consumption still transfers the original credential snapshot");
	consumed.credentials.reset();
	CHECK(reservation->completionStatus(issuer)->phase == Phase::Installing, "issuer completion survives snapshot transfer and release");
	CHECK(consumed.completion.installed() == -EBUSY &&
		Process::consumeForkInstallationForFixture(consumed.completion, 41, child) == 0 &&
		consumed.completion.installed() == 0 && ready(notification), "exact snapshot consumption precedes installation notification");
	status = reservation->completionStatus(issuer);
	CHECK(status && status->installedAndNotified() && status->child == 41, "the issuer observes the complete terminal installation result");
	CHECK(consumed.completion.installed() == -EALREADY && consumed.completion.fail(EIO) == -EALREADY &&
		reservation->consume(writer.fd(), 42, false, child).result == Result::AlreadyConsumed && reservation->completionStatus(issuer)->installedAndNotified(),
		"repeated completion and reservation replay cannot replace installed state");
	writer = FD();
	CHECK(!reservation->abandonIfUnreferenced() && ready(notification), "last-writer closure does not rewrite an installed result");
}

static void failureAndHandleOwnership() {
	auto child = std::make_shared<Process>();
	auto issuer = std::make_shared<Process>();
	FD writer;
	auto reservation = ForkReservation::create(snapshot(issuer), writer);
	auto notification = reservation->completionDescriptor(issuer);
	{
		auto consumed = reservation->consume(writer.fd(), 51, false, child);
		CHECK(consumed.completion.fail(0) == -EINVAL && consumed.completion.fail(-ENOMEM) == -EINVAL && !ready(notification),
			"invalid failure codes preserve the unfinished installation handle");
		ForkReservation::Completion moved(std::move(consumed.completion));
		CHECK(consumed.completion.installed() == -EALREADY && moved.fail(ENOMEM) == 0, "moving a handle transfers its one completion right");
	}
	auto status = reservation->completionStatus(issuer);
	CHECK(status && status->phase == Phase::Failed && status->error == -ENOMEM && status->notificationError == 0 && !status->installedAndNotified() && ready(notification),
		"explicit construction failure stays failed after all handles are destroyed");
	FD abandonedWriter;
	auto unwound = ForkReservation::create(snapshot(issuer), abandonedWriter);
	try {
		auto consumed = unwound->consume(abandonedWriter.fd(), 52, false, child);
		if (consumed.result != Result::Success) throw std::runtime_error("consume before unwind");
		throw std::bad_alloc();
	} catch (const std::bad_alloc&) {}
	status = unwound->completionStatus(issuer);
	CHECK(status && status->phase == Phase::Failed && status->error == -ECANCELED && ready(unwound->completionDescriptor(issuer)),
		"construction unwinding cancels and notifies an unfinished operation");
	CHECK(unwound->consume(abandonedWriter.fd(), 53, false, child).result == Result::AlreadyConsumed, "construction failure does not restore spent authority");
	FD firstWriter, secondWriter;
	auto first = ForkReservation::create(snapshot(issuer), firstWriter);
	auto second = ForkReservation::create(snapshot(issuer), secondWriter);
	auto one = first->consume(firstWriter.fd(), 61, false, child);
	auto two = second->consume(secondWriter.fd(), 62, false, child);
	one.completion = std::move(two.completion);
	CHECK(first->completionStatus(issuer)->error == -ECANCELED && ready(first->completionDescriptor(issuer)) &&
		second->completionStatus(issuer)->phase == Phase::Installing && !ready(second->completionDescriptor(issuer)),
		"move assignment cancels the displaced operation without completing its replacement");
	moveHandle(one.completion, one.completion);
	CHECK(Process::consumeForkInstallationForFixture(one.completion, 62, child) == 0 &&
		one.completion.installed() == 0 && second->completionStatus(issuer)->installedAndNotified(),
		"self-move preserves the owned operation and completion reaches the replacement record");
}

static void operationIsolationAndCompetition() {
	auto child = std::make_shared<Process>();
	auto issuer = std::make_shared<Process>();
	FD firstWriter, secondWriter;
	auto first = ForkReservation::create(snapshot(issuer), firstWriter);
	auto second = ForkReservation::create(snapshot(issuer), secondWriter);
	// Deliberately equal reported PIDs: these controls test record ownership,
	// not native process-generation authentication, which is still unconnected.
	auto one = first->consume(firstWriter.fd(), 71, false, child);
	auto two = second->consume(secondWriter.fd(), 71, false, child);
	CHECK(Process::consumeForkInstallationForFixture(two.completion, 71, child) == 0 &&
		two.completion.installed() == 0 && ready(second->completionDescriptor(issuer)) && !ready(first->completionDescriptor(issuer)) &&
		first->completionStatus(issuer)->phase == Phase::Installing, "out-of-order completion cannot wake another operation with the same reported PID");
	CHECK(one.completion.fail(ECHILD) == 0 && first->completionStatus(issuer)->error == -ECHILD && second->completionStatus(issuer)->installedAndNotified(),
		"a late failure is confined to its original operation");
	FD competingWriter;
	auto competing = ForkReservation::create(snapshot(issuer), competingWriter);
	std::shared_ptr<Process> contenders[] = {std::make_shared<Process>(), std::make_shared<Process>()};
	std::optional<ForkReservation::Consumption> results[2];
	std::atomic<unsigned> arrived{0};
	auto attempt = [&](unsigned index) {
		++arrived;
		while (arrived.load() != 2) std::this_thread::yield();
		results[index].emplace(competing->consume(competingWriter.fd(), 81 + index, false, contenders[index]));
	};
	std::thread a(attempt, 0), b(attempt, 1);
	a.join(); b.join();
	unsigned winner = results[0]->result == Result::Success ? 0 : 1;
	CHECK(results[winner]->result == Result::Success && results[1 - winner]->result == Result::AlreadyConsumed &&
		results[1 - winner]->completion.installed() == -EALREADY && !ready(competing->completionDescriptor(issuer)),
		"competing consumption produces exactly one unfinished installation handle");
	CHECK(Process::consumeForkInstallationForFixture(results[winner]->completion, 81 + winner, contenders[1 - winner]) == -ESRCH,
		"a competing process cannot use the winner's PID to complete its handoff");
	CHECK(Process::consumeForkInstallationForFixture(results[winner]->completion, 81 + winner, contenders[winner]) == 0 &&
		results[winner]->completion.installed() == 0 && competing->completionStatus(issuer)->child == static_cast<pid_t>(81 + winner),
		"only the successful consumer can finish the recorded operation");
}

static void abandonmentAndSnapshotRelease() {
	auto issuer = std::make_shared<Process>();
	std::weak_ptr<ForkReservation> weakReservation;
	bool releaseObserved = false;
	std::shared_ptr<const ForkCredentials> captured(new ForkCredentials{ {}, {}, false, {}, issuer },
		[&](const ForkCredentials* credentials) {
			// Reenter the real status query. Holding the reservation mutex during
			// snapshot destruction would deadlock; the test has an outer deadline.
			auto reservation = weakReservation.lock();
			auto status = reservation ? reservation->completionStatus(issuer) : std::nullopt;
			releaseObserved = status && status->phase == Phase::Abandoned;
			delete credentials;
		});
	FD writer;
	auto reservation = ForkReservation::create(std::move(captured), writer);
	weakReservation = reservation;
	auto notification = reservation->completionDescriptor(issuer);
	FD retained(fcntl(writer.fd(), F_DUPFD_CLOEXEC, 0));
	if (retained.fd() < 0) throw std::runtime_error("retain authority writer");
	writer = FD();
	CHECK(!reservation->abandonIfUnreferenced() && !ready(notification) && !releaseObserved,
		"a retained writer prevents premature abandonment or completion");
	retained = FD();
	CHECK(reservation->abandonIfUnreferenced() && releaseObserved && ready(notification),
		"last-writer abandonment notifies and releases the snapshot outside its mutex");
	auto status = reservation->completionStatus(issuer);
	CHECK(status && status->phase == Phase::Abandoned && status->error == -ECANCELED && status->child == 0 && !status->installedAndNotified() &&
		!reservation->abandonIfUnreferenced(), "abandonment has one terminal non-installation result");
}

static void expiredIssuerAndRecordLifetime() {
	auto child = std::make_shared<Process>();
	alignas(Process) unsigned char storage[sizeof(Process)];
	auto destroy = [](Process* process) { process->~Process(); };
	Issuer issuer(new (storage) Process(), destroy);
	std::weak_ptr<Process> oldIssuer = issuer;
	FD writer;
	auto reservation = ForkReservation::create(snapshot(issuer), writer);
	auto consumed = reservation->consume(writer.fd(), 91, false, child);
	auto notification = reservation->completionDescriptor(issuer);
	CHECK(Process::consumeForkInstallationForFixture(consumed.completion, 91, child) == 0,
		"the child consumes captured state before releasing its parent snapshot");
	consumed.credentials.reset();
	issuer.reset();
	Issuer replacement(new (storage) Process(), destroy);
	CHECK(oldIssuer.expired() && !reservation->completionStatus(replacement) && !reservation->completionDescriptor(replacement),
		"reusing an expired issuer's exact address does not rebind its completion authority");
	CHECK(consumed.completion.installed() == 0 && ready(notification), "a retained child completion can finish after the issuer disappears");
	replacement.reset();
	auto liveIssuer = std::make_shared<Process>();
	FD otherWriter;
	auto other = ForkReservation::create(snapshot(liveIssuer), otherWriter);
	auto active = other->consume(otherWriter.fd(), 92, false, child);
	auto retainedNotification = other->completionDescriptor(liveIssuer);
	other.reset();
	CHECK(active.completion.fail(EIO) == 0 && ready(retainedNotification), "a moved installation handle retains its record after the reservation wrapper is released");
}

static void expiredChild() {
	auto issuer = std::make_shared<Process>();
	alignas(Process) unsigned char storage[sizeof(Process)];
	auto destroy = [](Process* process) { process->~Process(); };
	std::shared_ptr<Process> first(new (storage) Process(), destroy);
	std::weak_ptr<Process> previous = first;
	FD writer;
	auto reservation = ForkReservation::create(snapshot(issuer), writer);
	auto consumed = reservation->consume(writer.fd(), 92, false, first);
	first.reset();
	if (!previous.expired()) throw std::runtime_error("completion retained the expired child");
	std::shared_ptr<Process> replacement(new (storage) Process(), destroy);
	CHECK(Process::consumeForkInstallationForFixture(consumed.completion, 92, replacement) == -ESRCH &&
		consumed.completion.installed() == -EBUSY && !ready(reservation->completionDescriptor(issuer)),
		"reused child PID and address cannot resume a dead recipient's installation");
	CHECK(consumed.completion.fail(ESRCH) == 0 && ready(reservation->completionDescriptor(issuer)) &&
		reservation->completionStatus(issuer)->error == -ESRCH,
		"the failed handoff still notifies only its issuer");
}

static void notificationFailure() {
	auto child = std::make_shared<Process>();
	auto issuer = std::make_shared<Process>();
	FD writer;
	auto reservation = ForkReservation::create(snapshot(issuer), writer);
	auto notification = reservation->completionDescriptor(issuer);
	uint64_t saturated = UINT64_MAX - 1;
	if (write(notification->fd(), &saturated, sizeof(saturated)) != static_cast<ssize_t>(sizeof(saturated))) throw std::runtime_error("fill notification fault fixture");
	CHECK(ready(notification) && !reservation->completionStatus(issuer)->installedAndNotified(), "readiness alone is not proof of installation");
	auto consumed = reservation->consume(writer.fd(), 101, false, child);
	CHECK(Process::consumeForkInstallationForFixture(consumed.completion, 101, child) == 0 &&
		consumed.completion.installed() == -EAGAIN, "nonblocking notification failure is returned to the installing caller");
	auto status = reservation->completionStatus(issuer);
	CHECK(status && status->phase == Phase::Installed && status->error == 0 && status->notificationError == -EAGAIN && !status->installedAndNotified(),
		"notification failure preserves the installation outcome without claiming notified success");
	CHECK(consumed.completion.installed() == -EALREADY && reservation->completionStatus(issuer)->notificationError == -EAGAIN,
		"a repeated completion cannot hide a failed notification");
}

static void allocationFailureCleanup() {
	auto issuer = std::make_shared<Process>();
	auto captured = snapshot(issuer);
	unsigned failuresExercised = 0;
	bool reachedSuccess = false, cleanupCorrect = true;
	for (int budget = 0; budget != 16; ++budget) {
		FD writer(open("/dev/null", O_RDONLY | O_CLOEXEC));
		if (writer.fd() < 0) throw std::runtime_error("open caller descriptor");
		int original = writer.fd();
		unsigned before = descriptors();
		long owners = captured.use_count();
		allocationBudget.store(budget);
		try {
			auto reservation = ForkReservation::create(captured, writer);
			allocationBudget.store(-1);
			reachedSuccess = reservation->completionStatus(issuer)->phase == Phase::Pending;
			break;
		} catch (const std::bad_alloc&) {
			allocationBudget.store(-1);
			++failuresExercised;
			cleanupCorrect &= writer.fd() == original && fcntl(original, F_GETFD) >= 0 && descriptors() == before && captured.use_count() == owners;
		} catch (...) {
			allocationBudget.store(-1);
			throw;
		}
	}
	CHECK(failuresExercised > 0 && reachedSuccess, "factory controls exercise each allocation failure before a successful creation");
	CHECK(cleanupCorrect, "failed factory allocations release captured references and endpoints while preserving the caller's descriptor");
	FD writer;
	bool rejected = false;
	try { (void)ForkReservation::create(snapshot({}), writer); } catch (const std::invalid_argument&) { rejected = true; }
	CHECK(rejected && writer.fd() == -1, "a missing issuer is rejected before publishing client authority");
}

int main() {
	static_assert(!std::is_copy_constructible<ForkReservation::Completion>::value);
	static_assert(!std::is_copy_assignable<ForkReservation::Completion>::value);
	static_assert(std::is_nothrow_move_constructible<ForkReservation::Completion>::value);
	static_assert(std::is_nothrow_move_assignable<ForkReservation::Completion>::value);
	setvbuf(stdout, nullptr, _IOLBF, 0);
	alarm(15);
	try {
		identityAndInstallation();
		failureAndHandleOwnership();
		operationIsolationAndCompetition();
		abandonmentAndSnapshotRelease();
		expiredIssuerAndRecordLifetime();
		expiredChild();
		notificationFailure();
		allocationFailureCleanup();
	} catch (const std::exception& exception) {
		allocationBudget.store(-1);
		std::fprintf(stderr, "FAIL setup: %s\n", exception.what());
		return 2;
	}
	std::printf("%s (%d checks, %d failures)\n", failures ? "FAILED" : "OK", checks, failures);
	return failures != 0;
}
