// The production Registry template, real native locks, and allocation failures.
// No Process, task, guest, or fork-birth authority is modeled by these entries.
#include <darlingserver/registry.hpp>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <future>
#include <new>
#include <stdexcept>
#include <thread>
#include <sys/wait.h>
#include <unistd.h>

static thread_local unsigned failAllocation = 0;
void* operator new(std::size_t length) {
	if (failAllocation && --failAllocation == 0) throw std::bad_alloc();
	if (void* memory = std::malloc(length ? length : 1)) return memory;
	throw std::bad_alloc();
}
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }

struct Entry {
	using ID = int;
	using NSID = int;
	int nativeID, namespaceID;
	DarlingServer::EternalID identity = DarlingServer::EternalIDInvalid;
	std::function<void()> onDestroy;
	Entry(int native, int namespaced): nativeID(native), namespaceID(namespaced) {}
	~Entry() { if (onDestroy) onDestroy(); }
	ID id() const noexcept { return nativeID; }
	NSID nsid() const noexcept { return namespaceID; }
	DarlingServer::EternalID eternalID() const noexcept { return identity; }
	void _setEternalID(DarlingServer::EternalID value) noexcept { identity = value; }
};
using Registry = DarlingServer::Registry<Entry>;
static unsigned checks = 0, failures = 0;
static void check(bool value, const char* description) {
	++checks;
	if (!value) ++failures;
	std::printf("%s %s\n", value ? "PASS" : "FAIL", description);
	std::fflush(stdout);
}
static bool indexed(Registry& registry, const std::shared_ptr<Entry>& entry) {
	return registry.lookupEntryByID(entry->id()) == entry &&
		registry.lookupEntryByNSID(entry->nsid()) == entry &&
		registry.lookupEntryByEternalID(entry->eternalID()) == entry;
}

static void registrationCompatibility() {
	{
		Registry registry{};
		auto original = std::make_shared<Entry>(1, 11);
		registry.registerEntry(original);
		const auto identity = original->eternalID();
		auto candidate = std::make_shared<Entry>(2, 11);
		bool called = false;
		auto returned = registry.registerIfAbsent(11, [&] {
			called = true;
			return candidate;
		});
		check(returned == original && !called && indexed(registry, original) &&
			original->eternalID() == identity && registry.size() == 1 && registry.copyEntries().size() == 1 &&
			!registry.lookupEntryByID(2) && !registry.lookupEntryByEternalID(identity + 1) &&
			candidate->eternalID() == DarlingServer::EternalIDInvalid,
			"an existing namespace ID returns its entry without invoking the factory or changing indexes");
		auto next = std::make_shared<Entry>(2, 22);
		check(registry.registerEntry(next) && indexed(registry, next) && next->eternalID() == identity + 1,
			"an existing namespace ID lookup consumes no eternal identity");
	}
	for (unsigned collision = 0; collision < 2; ++collision) {
		Registry registry{};
		auto original = std::make_shared<Entry>(1, 11);
		registry.registerEntry(original);
		const auto identity = original->eternalID();
		const bool nativeCollision = collision == 0;
		auto candidate = std::make_shared<Entry>(nativeCollision ? 1 : 2, nativeCollision ? 22 : 11);
		bool accepted = registry.registerEntry(candidate, false);
		bool otherIndexAbsent = nativeCollision ? !registry.lookupEntryByNSID(22) : !registry.lookupEntryByID(2);
		check(!accepted && indexed(registry, original) && original->eternalID() == identity &&
			registry.size() == 1 && registry.copyEntries().size() == 1 && otherIndexAbsent &&
			!registry.lookupEntryByEternalID(identity + 1) &&
			candidate->eternalID() == DarlingServer::EternalIDInvalid,
			nativeCollision ? "a native ID collision is rejected without changing indexes or candidate identity"
				: "a namespace ID collision is rejected without changing indexes or candidate identity");
		auto next = std::make_shared<Entry>(2, 22);
		check(registry.registerEntry(next) && indexed(registry, next) && next->eternalID() == identity + 1,
			nativeCollision ? "a rejected native ID collision consumes no eternal identity"
				: "a rejected namespace ID collision consumes no eternal identity");
	}
	{
		Registry registry{};
		auto original = std::make_shared<Entry>(1, 11);
		registry.registerEntry(original);
		const auto identity = original->eternalID();
		auto replacement = std::make_shared<Entry>(1, 11);
		check(registry.registerEntry(replacement, true) && indexed(registry, replacement) &&
			registry.size() == 1 && replacement->eternalID() == identity + 1,
			"successful replacement updates both ordinary indexes and publishes a new eternal identity");
		check(original->eternalID() == identity && registry.lookupEntryByEternalID(identity) == original &&
			registry.copyEntries().size() == 2,
			"successful replacement preserves the previous entry's eternal-ID mapping");
	}
}

// The worker explicitly announces its lookup boundary before the main thread
// holds the target registry lock and releases it to attempt that lookup.
static bool lookupWaits(Registry& target, const std::function<bool()>& lookup,
	const std::function<bool(const std::function<bool()>&)>& workerBody) {
	std::promise<void> ready, begin;
	std::promise<bool> done;
	auto readyEvent = ready.get_future();
	auto beginEvent = begin.get_future();
	auto completion = done.get_future();
	std::thread worker([&] {
		bool result = workerBody([&] {
			ready.set_value();
			beginEvent.wait();
			return lookup();
		});
		done.set_value(result);
	});
	readyEvent.wait();
	auto lock = target.scopedLock();
	begin.set_value();
	bool blocked = completion.wait_for(std::chrono::milliseconds(80)) == std::future_status::timeout;
	lock.unlock();
	bool result = completion.get();
	worker.join();
	return blocked && result;
}

static void scopedFactories() {
	Registry first{}, second{};
	auto one = std::make_shared<Entry>(1, 11), two = std::make_shared<Entry>(2, 22);
	first.registerEntry(one); second.registerEntry(two);
	const std::function<bool()> lookups[] = {
		[&] { return first.lookupEntryByID(1) == one; },
		[&] { return first.lookupEntryByNSID(11) == one; },
		[&] { return first.lookupEntryByEternalID(one->eternalID()) == one; },
	};
	for (const auto& lookup : lookups) {
		check(lookupWaits(first, lookup, [&](const auto& gatedLookup) {
			bool caught = false;
			try {
				first.registerIfAbsent(99, []() -> std::shared_ptr<Entry> {
					throw std::runtime_error("injected factory failure");
				});
			} catch (const std::runtime_error&) { caught = true; }
			return gatedLookup() && caught;
		}), "a throwing factory restores locking for a subsequent lookup");
	}
	check(first.size() == 1 && indexed(first, one), "factory failure preserves the original registry");
	check(lookupWaits(second, [&] { return indexed(second, two); }, [&](const auto& gatedLookup) {
		bool result = false;
		first.registerIfAbsent(99, [&]() -> std::shared_ptr<Entry> {
			result = gatedLookup();
			return nullptr;
		});
		return result;
	}), "a factory cannot skip another instance's native lock");
	bool reentrant = false;
	first.registerIfAbsent(99, [&]() -> std::shared_ptr<Entry> {
		reentrant = indexed(first, one);
		return nullptr;
	});
	check(reentrant && first.size() == 1, "a factory can look up its own existing entries without relocking");
}

static bool isolated(const std::function<bool()>& operation) {
	std::fflush(nullptr);
	pid_t child = fork();
	if (child < 0) return false;
	if (!child) {
		alarm(2);
		try { _exit(operation() ? 0 : 1); } catch (...) { _exit(1); }
	}
	int status = 0;
	pid_t waited;
	do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
	return waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static void nestedAndRelease() {
	check(isolated([] {
		Registry first{}, second{};
		auto one = std::make_shared<Entry>(1, 11), two = std::make_shared<Entry>(2, 22);
		first.registerEntry(one); second.registerEntry(two);
		bool during = false, after = false, afterThrow = false;
		first.registerIfAbsent(99, [&]() -> std::shared_ptr<Entry> {
			second.registerIfAbsent(99, [&]() -> std::shared_ptr<Entry> {
				during = indexed(first, one) && indexed(second, two);
				return nullptr;
			});
			after = indexed(first, one);
			try {
				second.registerIfAbsent(99, []() -> std::shared_ptr<Entry> { throw std::runtime_error("nested failure"); });
			} catch (const std::runtime_error&) { afterThrow = indexed(first, one); }
			return nullptr;
		});
		return during && after && afterThrow;
	}), "nested factories preserve every held instance and restore outer scope on return or throw");
	check(isolated([] {
		Registry registry{};
		bool destroyed = false, rejected = false;
		try {
			registry.registerIfAbsent(11, [&] {
				auto entry = std::make_shared<Entry>(1, 11);
				entry->onDestroy = [&] { destroyed = registry.size() == 0; };
				failAllocation = 1;
				return entry;
			});
		} catch (const std::bad_alloc&) { rejected = true; }
		failAllocation = 0;
		return rejected && destroyed && registry.size() == 0;
	}), "a rejected factory result is destroyed after the registry lock is released");
}

static void publicationFaults(bool factory, bool populated, bool replace) {
	unsigned rejected = 0;
	bool reachedNonthrowingAttempt = false;
	for (unsigned failure = 1; failure <= 20; ++failure) {
		Registry registry{};
		std::shared_ptr<Entry> original;
		if (populated) {
			original = std::make_shared<Entry>(1, 11);
			registry.registerEntry(original);
		}
		auto candidate = std::make_shared<Entry>(replace ? 1 : 2, replace ? 11 : 22);
		std::function<std::shared_ptr<Entry>()> create = [candidate] { return candidate; };
		bool failed = false, accepted = false;
		failAllocation = failure;
		try {
			accepted = factory ? registry.registerIfAbsent(candidate->nsid(), std::move(create)) == candidate
				: registry.registerEntry(candidate, replace);
		} catch (const std::bad_alloc&) { failed = true; }
		failAllocation = 0;
		if (!failed) {
			reachedNonthrowingAttempt = true;
			check(accepted && indexed(registry, candidate), "publication succeeds when no allocation is refused");
			break;
		}
		++rejected;
		bool unchanged = registry.size() == (populated ? 1 : 0) &&
			candidate->eternalID() == DarlingServer::EternalIDInvalid &&
			!registry.lookupEntryByEternalID(populated ? original->eternalID() + 1 : 0);
		if (original) unchanged = unchanged && indexed(registry, original);
		if (!replace) unchanged = unchanged && !registry.lookupEntryByID(2) && !registry.lookupEntryByNSID(22);
		check(unchanged, "an allocation failure preserves all indexes, prior values, and the unpublished identity");
		bool retried = factory ? registry.registerIfAbsent(candidate->nsid(), [candidate] { return candidate; }) == candidate
			: registry.registerEntry(candidate, replace);
		check(retried && indexed(registry, candidate) && candidate->eternalID() == (populated ? original->eternalID() + 1 : 0),
			"a failed publication consumes no identity and a clean retry publishes every index");
	}
	check(reachedNonthrowingAttempt, "allocation sweep reaches a nonthrowing publication attempt within its limit");
	check(rejected >= (replace ? 1U : 3U), "allocation injection reached every relevant index publication");
}

#if REGISTRY_BEFORE_PUBLICATION
static void initializationBoundary() {
	Registry registry{};
	auto parent = std::make_shared<Entry>(1, 11);
	registry.registerEntry(parent);
	auto failed = std::make_shared<Entry>(2, 22);
	DarlingServer::EternalID rejectedID = DarlingServer::EternalIDInvalid;
	bool hidden = false, parentVisible = false, caught = false;
	try {
		registry.registerIfAbsent(22, [failed] { return failed; }, [&](const auto& entry, auto reservedID) {
			rejectedID = reservedID;
			entry->_setEternalID(reservedID); // as the task initialization caller does
			hidden = !registry.lookupEntryByID(2) && !registry.lookupEntryByNSID(22) &&
				!registry.lookupEntryByEternalID(reservedID) && registry.size() == 1 &&
				registry.copyEntries() == std::vector<std::shared_ptr<Entry>>{parent};
			parentVisible = indexed(registry, parent);
			throw std::runtime_error("native initialization or monitor failure");
		});
	} catch (const std::runtime_error&) { caught = true; }
	check(hidden && parentVisible, "initialization can read its parent but cannot observe pending empty index slots");
	check(caught && indexed(registry, parent) && registry.size() == 1 && !registry.lookupEntryByID(2) && !registry.lookupEntryByNSID(22),
		"callback failure rolls back all unpublished slots without altering existing entries");
	auto next = std::make_shared<Entry>(3, 33);
	registry.registerIfAbsent(33, [next] { return next; }, [&](const auto&, auto reservedID) {
		check(reservedID != rejectedID, "a failed native initialization's reserved identity is never handed to the next callback");
		failAllocation = 1;
	});
	const bool finalCommitDidNotAllocate = failAllocation == 1;
	failAllocation = 0;
	check(finalCommitDidNotAllocate && indexed(registry, next) && next->eternalID() == rejectedID + 1,
		"no allocation follows a successful publication callback and failed reservations leave an identity gap");
	bool invoked = false;
	auto existing = registry.registerIfAbsent(33, [] { return std::make_shared<Entry>(30, 33); },
		[&](const auto&, auto) { invoked = true; });
	registry.registerIfAbsent(44, [] { return std::shared_ptr<Entry>(); },
		[&](const auto&, auto) { invoked = true; });
	check(existing == next && !invoked, "existing entries and empty factories do not invoke initialization");
	check(lookupWaits(registry, [&] { return indexed(registry, parent); }, [&](const auto& gatedLookup) { return gatedLookup(); }),
		"callback exception unwinding leaves native lookup locking active");

	unsigned refused = 0;
	for (unsigned failure = 1; failure <= 12; ++failure) {
		Registry empty{};
		auto candidate = std::make_shared<Entry>(4, 44);
		bool callback = false, allocationFailed = false;
		std::function<std::shared_ptr<Entry>()> factory = [candidate] { return candidate; };
		std::function<void(const std::shared_ptr<Entry>&, DarlingServer::EternalID)> initialize =
			[&](const auto&, auto) { callback = true; };
		failAllocation = failure;
		try { empty.registerIfAbsent(44, std::move(factory), std::move(initialize)); }
		catch (const std::bad_alloc&) { allocationFailed = true; }
		failAllocation = 0;
		if (!allocationFailed) break;
		++refused;
		check(!callback && empty.size() == 0 && !empty.lookupEntryByID(4) && !empty.lookupEntryByNSID(44),
			"each registry-slot allocation failure occurs before native initialization and leaves no indexes");
		empty.registerIfAbsent(44, [candidate] { return candidate; });
		check(candidate->eternalID() == 0, "a slot allocation failure before initialization consumes no identity");
	}
	check(refused >= 3, "the initialization boundary was tested across all three map allocations");
}
#endif

static void preparedRegistration() {
	Registry registry;
	std::promise<void> entered, release;
	auto releaseFuture = release.get_future().share();
	auto worker = std::async(std::launch::async, [&] {
		return registry.registerPreparedIfAbsent(11, [] { return std::make_shared<Entry>(1, 11); },
			[&](const std::shared_ptr<Entry>& candidate, DarlingServer::EternalID id) {
				check(id == 0 && candidate->eternalID() == DarlingServer::EternalIDInvalid,
					"prepared entry has a reserved identity but is not published");
				entered.set_value();
				releaseFuture.wait();
			});
	});
	entered.get_future().wait();
	check(!registry.lookupEntryByID(1) && !registry.lookupEntryByNSID(11) && registry.size() == 0,
		"pending registration is invisible to all public indexes");
	check(!registry.unregisterEntryByID(1) && !registry.unregisterEntryByNSID(11) &&
		!registry.unregistryEntryByEternalID(0) && registry.size() == 0,
		"unpublished preallocated slots cannot be removed through public unregister calls");
	auto independent = std::make_shared<Entry>(2, 22);
	check(registry.registerEntry(independent) && indexed(registry, independent),
		"unrelated registration proceeds while preparation waits outside lock");
	auto duplicate = std::async(std::launch::async, [&] {
		return registry.registerIfAbsent(11, [] { return std::make_shared<Entry>(3, 11); });
	});
	auto sameNative = std::async(std::launch::async, [&] {
		return registry.registerIfAbsent(44, [] { return std::make_shared<Entry>(1, 44); });
	});
	check(duplicate.wait_for(std::chrono::milliseconds(20)) == std::future_status::timeout,
		"same namespace waits for the pending owner");
	check(sameNative.wait_for(std::chrono::milliseconds(20)) == std::future_status::timeout,
		"same native ID waits for the pending owner");
	release.set_value();
	auto accepted = worker.get();
	check(indexed(registry, accepted) && duplicate.get() == accepted && registry.size() == 2,
		"prepared publication commits once and wakes the duplicate caller");
	check(!sameNative.get() && indexed(registry, accepted) && !registry.lookupEntryByNSID(44),
		"native-ID waiter cannot replace the prepared publication after waking");
	try {
		registry.registerPreparedIfAbsent(33, [] { return std::make_shared<Entry>(3, 33); },
			[](const std::shared_ptr<Entry>&, DarlingServer::EternalID) { throw std::runtime_error("cancel"); });
	} catch (const std::runtime_error&) {}
	check(!registry.lookupEntryByID(3) && !registry.lookupEntryByNSID(33) && registry.size() == 2,
		"failed preparation removes both unpublished reservations");
	auto retry = registry.registerPreparedIfAbsent(33, [] { return std::make_shared<Entry>(3, 33); },
		[](const std::shared_ptr<Entry>&, DarlingServer::EternalID) {});
	check(indexed(registry, retry) && retry->eternalID() > accepted->eternalID(),
		"retry receives a new identity after rollback");
}

int main() {
	alarm(15);
	registrationCompatibility();
	preparedRegistration();
	scopedFactories();
	nestedAndRelease();
	publicationFaults(false, false, false);
	publicationFaults(true, false, false);
	publicationFaults(false, true, false);
	publicationFaults(true, true, false);
	publicationFaults(false, true, true);
#if REGISTRY_BEFORE_PUBLICATION
	initializationBoundary();
#endif
	std::printf("%u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
