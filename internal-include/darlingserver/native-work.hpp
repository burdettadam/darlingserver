#ifndef _DARLINGSERVER_NATIVE_WORK_HPP_
#define _DARLINGSERVER_NATIVE_WORK_HPP_

#include <chrono>
#include <functional>
#include <mutex>
#include <optional>
#include <system_error>
#include <utility>

namespace DarlingServer {

// A lower native operation can stop before finishing without inventing a guest
// errno. The owning Process must still apply its authoritative publication and
// partial-progress rules. Neither a stop nor a deadline proves that another
// native operation, callback or image has completed.
enum class NativeWorkStop {
	None,
	Cancelled,
	TimedOut,
};

struct [[nodiscard]] NativeWorkOutcome {
	int error = 0;
	NativeWorkStop stop = NativeWorkStop::None;
	bool succeeded() const noexcept { return error == 0 && stop == NativeWorkStop::None; }
};

// This context is used only by synchronous native-worker code. Its predicate
// must be nonblocking and read retained cancellation state only: never acquire
// a Process/Thread lock, invoke duct-tape, or refer to a discardable caller
// stack. Copying a token into the predicate keeps that state independently
// owned while lower layers hold their own native mutexes.
class NativeWorkContext {
public:
	using Clock = std::chrono::steady_clock;
private:
	std::function<bool()> _cancelled;
	std::optional<Clock::time_point> _deadline;
	static constexpr int waitSliceMilliseconds = 25;
public:
	NativeWorkContext() = default;
	explicit NativeWorkContext(std::function<bool()> cancelled): _cancelled(std::move(cancelled)) {}

	// Add a cancellation source without converting an inherited deadline
	// into cancellation or extending it when work changes owners.
	NativeWorkContext withCancellation(std::function<bool()> extra) const {
		auto result = *this;
		if (!result._cancelled) result._cancelled = std::move(extra);
		else if (extra) result._cancelled = [prior = std::move(result._cancelled), next = std::move(extra)] {
			return prior() || next();
		};
		return result;
	}

	NativeWorkOutcome checkpoint() const {
		if (_cancelled && _cancelled()) return {0, NativeWorkStop::Cancelled};
		if (_deadline && Clock::now() >= *_deadline) return {0, NativeWorkStop::TimedOut};
		return {};
	}

	// An inner stage can shorten a budget but cannot restart or extend the
	// caller's deadline. A deadline applies only at cooperative checkpoints;
	// it does not interrupt a syscall already executing on the native worker.
	NativeWorkContext withDeadline(Clock::time_point deadline) const {
		auto result = *this;
		if (!result._deadline || deadline < *result._deadline) result._deadline = deadline;
		return result;
	}

	// poll takes integral milliseconds. Round a positive remainder up so a
	// sub-millisecond remainder does not become a busy zero-time poll. Short
	// slices also let inherited cancellation domains be observed without a
	// separate wake descriptor or a new transport packet.
	int pollTimeoutMilliseconds() const {
		if (!_deadline) return waitSliceMilliseconds;
		const auto remaining = *_deadline - Clock::now();
		if (remaining <= Clock::duration::zero()) return 0;
		const auto slice = std::chrono::milliseconds(waitSliceMilliseconds);
		if (remaining >= slice) return waitSliceMilliseconds;
		const auto whole = std::chrono::duration_cast<std::chrono::milliseconds>(remaining);
		return static_cast<int>(whole.count() + (whole < remaining ? 1 : 0));
	}

	// The supplied lock must be associated and initially unowned. Success
	// leaves it owned; a returned stop leaves it unowned. Callers must not
	// inspect guarded state or publish success unless this outcome succeeds.
	NativeWorkOutcome lock(std::unique_lock<std::timed_mutex>& selected) const {
		if (!selected.mutex())
			throw std::system_error(std::make_error_code(std::errc::operation_not_permitted));
		if (selected.owns_lock())
			throw std::system_error(std::make_error_code(std::errc::resource_deadlock_would_occur));
		if (!_cancelled && !_deadline) {
			selected.lock();
			return {};
		}
		for (;;) {
			const auto before = checkpoint();
			if (!before.succeeded()) return before;
			if (!selected.try_lock_for(std::chrono::milliseconds(pollTimeoutMilliseconds()))) continue;
			const auto after = checkpoint();
			if (!after.succeeded()) selected.unlock();
			return after;
		}
	}
};
}
#endif
