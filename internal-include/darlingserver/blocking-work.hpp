#ifndef _DARLINGSERVER_BLOCKING_WORK_HPP_
#define _DARLINGSERVER_BLOCKING_WORK_HPP_

#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <utility>

namespace DarlingServer {
struct BlockingWork;

// Returned only after blocking work completes. A caller can move a heap result
// into the callable, retain a nonowning result pointer while suspended, and keep
// this token until it has copied that result. Do not retain it across another
// microthread suspension. The callable is never invoked by this owner.
class BlockingCompletion {
	std::function<void()> _captures;
public:
	BlockingCompletion() = default;
	explicit BlockingCompletion(std::function<void()>&& captures) noexcept: _captures(std::move(captures)) {}
	BlockingCompletion(BlockingCompletion&&) noexcept = default;
	BlockingCompletion& operator=(BlockingCompletion&&) noexcept = default;
	BlockingCompletion(const BlockingCompletion&) = delete;
	BlockingCompletion& operator=(const BlockingCompletion&) = delete;
};

// The Thread owns every accepted wait outside its discardable microthread
// stacks. The active/retired links and attachment flag use that Thread's native
// lock; the worker's separate completion gate protects its result and error.
struct BlockingWorkState {
	std::shared_ptr<BlockingWorkState> next;
	std::function<void()> function;
	std::exception_ptr error;
	void* stack = nullptr;
	bool attached = false;
};

class BlockingWorkList {
	std::shared_ptr<BlockingWorkState> _active, _retired;
public:
	void attach(std::shared_ptr<BlockingWorkState> value) noexcept {
		value->attached = true;
		value->next = std::move(_active);
		_active = std::move(value);
	}
	std::shared_ptr<BlockingWorkState> detach(BlockingWorkState* selected) noexcept {
		for (auto* slot = &_active; *slot; slot = &(*slot)->next) {
			if (slot->get() != selected) continue;
			auto value = std::move(*slot);
			*slot = std::move(value->next);
			value->attached = false;
			return value;
		}
		return {};
	}
	void retire(BlockingWorkState* selected) noexcept {
		auto value = detach(selected);
		if (!value) return;
		value->next = std::move(_retired);
		_retired = std::move(value);
	}
	void retireStack(void* stack) noexcept {
		for (auto* slot = &_active; *slot;) {
			if ((*slot)->stack != stack) { slot = &(*slot)->next; continue; }
			auto value = std::move(*slot);
			*slot = std::move(value->next);
			value->attached = false;
			value->next = std::move(_retired);
			_retired = std::move(value);
		}
	}
	// These helpers may release callable captures, so neither caller nor helper
	// retains the Thread lock while those destructors run. doWork itself cannot
	// keep local C++ owners across its getcontext/setcontext boundary.
	// The caller already holds mutex. Take the retirement owner before
	// publishing the unlock; never reacquire after a suspension wakes its
	// next native host. The RAII owner lives only in this ordinary helper.
	void drainAndUnlock(std::shared_mutex& mutex) {
		auto retired = std::move(_retired);
		mutex.unlock();
		while (retired) {
			auto next = std::move(retired->next);
			retired.reset();
			retired = std::move(next);
		}
	}
	void drain(std::shared_mutex& mutex) {
		mutex.lock();
		drainAndUnlock(mutex);
	}
	void discardStack(void* stack, std::shared_mutex& mutex) {
		{
			std::unique_lock lock(mutex);
			retireStack(stack);
		}
		drain(mutex);
	}
};
}
#endif
