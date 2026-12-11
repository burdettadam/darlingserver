// SPDX-License-Identifier: GPL-3.0-or-later
// Internal cooperative-admission contract, using owned native mutexes only.
#include <darlingserver/native-work.hpp>
#include <atomic>
#include <chrono>
#include <future>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <unistd.h>

using namespace DarlingServer;
using namespace std::chrono_literals;

namespace {
unsigned controls = 0;
void require(bool condition, const char* message) {
	if (!condition) throw std::runtime_error(message);
}
bool observed(const std::atomic<bool>& value) {
	const auto deadline = NativeWorkContext::Clock::now() + 2s;
	while (!value.load(std::memory_order_acquire)) {
		if (NativeWorkContext::Clock::now() >= deadline) return false;
		std::this_thread::yield();
	}
	return true;
}
template<class Function> void control(const char* name, Function run) {
	run(); ++controls; std::cout << "PASS " << name << '\n';
}
void canceledAdmission() {
	std::timed_mutex mutex;
	std::unique_lock held(mutex);
	std::atomic<bool> entered{false}, cancel{false};
	NativeWorkContext context([&]() noexcept {
		entered.store(true, std::memory_order_release);
		return cancel.load(std::memory_order_acquire);
	});
	auto result = std::async(std::launch::async, [&] {
		std::unique_lock selected(mutex, std::defer_lock);
		auto outcome = context.lock(selected);
		return std::make_pair(outcome, selected.owns_lock());
	});
	const bool started = observed(entered);
	cancel.store(true, std::memory_order_release);
	const bool stoppedWhileHeld = result.wait_for(2s) == std::future_status::ready;
	const bool retainedOwner = held.owns_lock();
	held.unlock();
	const auto outcome = result.get();
	require(started && stoppedWhileHeld && retainedOwner, "cancellation must leave admission while the other owner still holds the mutex");
	require(outcome.first.error == 0 && outcome.first.stop == NativeWorkStop::Cancelled &&
		!outcome.first.succeeded() && !outcome.second, "stopped admission must not own the lock or report success");
	require(mutex.try_lock(), "canceled waiter must not retain mutex ownership");
	mutex.unlock();
}
void deadlineAdmission() {
	std::timed_mutex mutex;
	std::unique_lock held(mutex);
	const auto context = NativeWorkContext{}.withDeadline(NativeWorkContext::Clock::now() + 30ms);
	auto result = std::async(std::launch::async, [&] {
		std::unique_lock selected(mutex, std::defer_lock);
		auto outcome = context.lock(selected);
		return std::make_pair(outcome, selected.owns_lock());
	});
	const bool stoppedWhileHeld = result.wait_for(2s) == std::future_status::ready;
	held.unlock();
	const auto outcome = result.get();
	require(stoppedWhileHeld && outcome.first.stop == NativeWorkStop::TimedOut &&
		outcome.first.error == 0 && !outcome.second, "deadline must include contended lock admission");
}
void deadlineComposition() {
	const auto now = NativeWorkContext::Clock::now();
	const auto expired = NativeWorkContext{}.withDeadline(now - 1ms).withDeadline(now + 1h);
	const auto shortened = NativeWorkContext{}.withDeadline(now + 1h).withDeadline(now - 1ms);
	std::timed_mutex mutex;
	std::unique_lock first(mutex, std::defer_lock), second(mutex, std::defer_lock);
	require(expired.lock(first).stop == NativeWorkStop::TimedOut && !first.owns_lock(),
		"an inner stage must not extend the caller's expired deadline");
	require(shortened.lock(second).stop == NativeWorkStop::TimedOut && !second.owns_lock(),
		"an inner stage may shorten the budget before acquisition");
}
void ordinaryAdmission() {
	std::timed_mutex mutex;
	std::unique_lock held(mutex);
	std::atomic<bool> entered{false};
	auto result = std::async(std::launch::async, [&] {
		std::unique_lock selected(mutex, std::defer_lock);
		entered.store(true, std::memory_order_release);
		auto outcome = NativeWorkContext{}.lock(selected);
		return std::make_pair(outcome, selected.owns_lock());
	});
	const bool started = observed(entered);
	const bool waited = result.wait_for(30ms) == std::future_status::timeout;
	held.unlock();
	const auto outcome = result.get();
	require(started && waited && outcome.first.succeeded() && outcome.second,
		"an empty legacy context must wait and acquire without introducing a stop");
}
void lockOwnershipErrors() {
	NativeWorkContext context;
	std::unique_lock<std::timed_mutex> empty;
	bool rejected = false;
	try { (void)context.lock(empty); }
	catch (const std::system_error& error) { rejected = error.code() == std::errc::operation_not_permitted; }
	require(rejected && !empty.owns_lock(), "unassociated lock must be rejected");
	std::timed_mutex mutex;
	std::unique_lock held(mutex);
	rejected = false;
	try { (void)context.lock(held); }
	catch (const std::system_error& error) { rejected = error.code() == std::errc::resource_deadlock_would_occur; }
	require(rejected && held.owns_lock(), "already-owned lock must be rejected without releasing ownership");
}
}

int main() {
	alarm(15);
	try {
		control("cancellation while another owner holds the mutex", canceledAdmission);
		control("deadline includes contended admission", deadlineAdmission);
		control("nested stages preserve the earlier deadline", deadlineComposition);
		control("legacy admission waits for ordinary ownership", ordinaryAdmission);
		control("invalid admission preserves ownership", lockOwnershipErrors);
		std::cout << "PASS native work: " << controls << " controls\n";
		return 0;
	} catch (const std::exception& error) {
		std::cerr << "FAIL native work: " << error.what() << '\n';
		return 1;
	}
}
