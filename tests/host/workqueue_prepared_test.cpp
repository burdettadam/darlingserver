// Actual WorkQueue header, native workers, and caller-thread allocation denial.
#include <darlingserver/workers.hpp>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <unistd.h>

static thread_local bool refuseAllocation = false;
void* operator new(std::size_t size) {
	if (refuseAllocation) throw std::bad_alloc();
	if (void* result = std::malloc(size ? size : 1)) return result;
	throw std::bad_alloc();
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, std::size_t) noexcept { std::free(value); }

static unsigned checks = 0, failures = 0;
static void check(bool value, const char* description) {
	++checks;
	if (!value) ++failures;
	std::printf("%s %s\n", value ? "PASS" : "FAIL", description);
}

static bool mixedLaneProgress() {
	using Queue = DarlingServer::WorkQueue<unsigned>;
	std::mutex mutex;
	std::condition_variable condition;
	bool blocked = false, release = false, ordinaryRan = false;
	unsigned repeats = 0, repeatsBeforeOrdinary = 0;
	std::shared_ptr<Queue::PreparedItem> repeat;
	Queue* owner = nullptr;
	Queue queue([&](unsigned item) {
		std::unique_lock lock(mutex);
		if (item == 0) {
			blocked = true;
			condition.notify_all();
			condition.wait(lock, [&] { return release; });
		} else if (item == 1) {
			++repeats;
			if (!ordinaryRan && repeats < 10000) owner->pushPrepared(repeat);
		} else {
			repeatsBeforeOrdinary = repeats;
			ordinaryRan = true;
			condition.notify_all();
		}
	});
	owner = &queue;
	auto blocker = queue.prepare(0);
	repeat = queue.prepare(1);
	queue.pushPrepared(blocker);
	{
		std::unique_lock lock(mutex);
		if (!condition.wait_for(lock, std::chrono::seconds(2), [&] { return blocked; })) return false;
	}
	queue.push(2);
	queue.pushPrepared(repeat);
	{
		std::lock_guard lock(mutex);
		release = true;
		condition.notify_all();
	}
	std::unique_lock lock(mutex);
	bool completed = condition.wait_for(lock, std::chrono::seconds(2), [&] { return ordinaryRan; });
	std::printf("prepared callbacks before queued ordinary item: %u\n", repeatsBeforeOrdinary);
	return completed && repeatsBeforeOrdinary <= 1;
}

int main() {
	alarm(10);
	struct Item {
		int id;
		std::mutex* mutex = nullptr;
		std::condition_variable* condition = nullptr;
		bool* retired = nullptr;
		~Item() {
			if (!retired) return;
			std::lock_guard lock(*mutex);
			*retired = true;
			condition->notify_all();
		}
	};
	using Queue = DarlingServer::WorkQueue<std::shared_ptr<Item>>;
	constexpr unsigned workers = DarlingServer::Config::singleThreadedWorkQueue ? 1 : 2;
	std::mutex mutex;
	std::condition_variable condition;
	unsigned blocked = 0, completed = 0;
	bool release = false;
	bool payloadRetired = false;
	std::array<unsigned, 16> executions{};
	std::shared_ptr<Queue::PreparedItem> inlineFollowup;
	Queue* queuePointer = nullptr;
	Queue queue([&](const std::shared_ptr<Item>& item) {
		if (item->id == 10) queuePointer->pushPrepared(inlineFollowup);
		std::unique_lock lock(mutex);
		if (item->id == 0) {
			++blocked;
			condition.notify_all();
			condition.wait(lock, [&] { return release; });
		}
		++executions[item->id];
		++completed;
		condition.notify_all();
	});
	queuePointer = &queue;
	auto wait = [&](const auto& predicate) {
		std::unique_lock lock(mutex);
		return condition.wait_for(lock, std::chrono::seconds(2), predicate);
	};
	std::array<std::shared_ptr<Queue::PreparedItem>, workers> blockers;
	for (auto& blocker : blockers) {
		blocker = queue.prepare(std::make_shared<Item>(Item{0}));
		queue.pushPrepared(blocker);
	}
	check(wait([&] { return blocked == workers; }), "every permanent native worker is occupied before the prepared wake");
	auto reusable = queue.prepare(std::make_shared<Item>(Item{1}));
	auto payload = std::make_shared<Item>(Item{2});
	payload->mutex = &mutex;
	payload->condition = &condition;
	payload->retired = &payloadRetired;
	std::weak_ptr<Item> weakPayload = payload;
	auto ephemeral = queue.prepare(payload);
	std::weak_ptr<Queue::PreparedItem> weakSlot = ephemeral;
	payload.reset();
	refuseAllocation = true;
	queue.pushPrepared(reusable);
	for (unsigned i = 0; i < 20; ++i) queue.pushPrepared(reusable);
	queue.pushPrepared(ephemeral);
	ephemeral.reset();
	refuseAllocation = false;
	check(!weakSlot.expired() && !weakPayload.expired(), "the queue owns both the prepared slot and its payload while pending");
	auto ordinary = std::make_shared<Item>(Item{3});
	check(!queue.tryRunInline(ordinary), "pending prepared work prevents an inline operation overtaking the queue");
	{
		std::lock_guard lock(mutex);
		release = true;
	}
	condition.notify_all();
	check(wait([&] { return completed == workers + 2; }), "prepared posting progresses with busy workers and all caller allocations refused");
	{
		std::lock_guard lock(mutex);
		check(executions[1] == 1 && executions[2] == 1, "repeated pending wakeups coalesce and both distinct items run once");
	}
	refuseAllocation = true;
	queue.pushPrepared(reusable);
	refuseAllocation = false;
	check(wait([&] { return executions[1] == 2; }), "a consumed prepared slot can be reused without allocating");
	check(wait([&] { return payloadRetired; }) && weakSlot.expired() && weakPayload.expired(),
		"draining the queue releases an otherwise unowned slot and payload");

	if (DarlingServer::Config::singleThreadedWorkQueue) {
		inlineFollowup = queue.prepare(std::make_shared<Item>(Item{11}));
		auto item = std::make_shared<Item>(Item{10});
		bool ranInline = false;
		for (unsigned i = 0; i < 1000 && !ranInline; ++i) {
			ranInline = queue.tryRunInline(item);
			if (!ranInline) std::this_thread::sleep_for(std::chrono::milliseconds(1));
		}
		std::lock_guard lock(mutex);
		check(ranInline && executions[10] == 1 && executions[11] == 1,
			"the existing inline-drain path also consumes prepared follow-up work");
	}
	if (DarlingServer::Config::singleThreadedWorkQueue) {
		check(mixedLaneProgress(), "self-reposting prepared work cannot starve an already queued ordinary item");
	}
	std::printf("%u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
