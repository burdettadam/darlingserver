#ifndef _DARLINGSERVER_BLOCKING_WORK_HPP_
#define _DARLINGSERVER_BLOCKING_WORK_HPP_

#include <atomic>
#include <cstdint>
#include <exception>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

namespace DarlingServer {
class Thread;
struct BlockingWork;
struct BlockingWorkState;

enum class BlockingWorkExecution : uint8_t {
	Queued,
	Running,
	Completed,
};

enum class BlockingWorkPhase : uint8_t {
	Unspecified,
	ImageOperation,
	ExecPreparation,
	InitialCapture,
	ReplacementCapture,
	ExecStartup,
	ExecCompletion,
};

enum class BlockingWorkKind : uint8_t {
	Unspecified,
	Read,
	PositionedRead,
	DirectoryRead,
	LoaderPath,
	PrepareExec,
	CaptureMemory,
	DeliverStartup,
	ResidentPages,
	MappingLookup,
	NextRegion,
	PublishExec,
};

// Requests are independent of execution state. In particular, retiring a stack
// or an exec admission never means a native callback has returned. Multiple
// reasons accumulate; none interrupts a native syscall or chooses a guest errno.
enum class BlockingCancellationReason : uint32_t {
	None = 0,
	ExplicitRequest = 1u << 0,
	StackRetired = 1u << 1,
	ThreadDied = 1u << 2,
	ImageRetired = 1u << 3,
	AttemptRetired = 1u << 4,
	OriginUnavailable = 1u << 5,
	AdmissionRetired = 1u << 6,
	PhaseRetired = 1u << 7,
	ProcessDied = 1u << 8,
};

// Guest-facing work can stop on lifecycle retirement because those requests
// follow authoritative identity invalidation (or loss of its exact recipient).
// An explicit request alone does not choose an error for an otherwise live
// guest operation. Keep it observable without treating it as retirement.
inline constexpr uint32_t blockingRetirementReasons =
	static_cast<uint32_t>(BlockingCancellationReason::StackRetired) |
	static_cast<uint32_t>(BlockingCancellationReason::ThreadDied) |
	static_cast<uint32_t>(BlockingCancellationReason::ImageRetired) |
	static_cast<uint32_t>(BlockingCancellationReason::AttemptRetired) |
	static_cast<uint32_t>(BlockingCancellationReason::OriginUnavailable) |
	static_cast<uint32_t>(BlockingCancellationReason::AdmissionRetired) |
	static_cast<uint32_t>(BlockingCancellationReason::PhaseRetired) |
	static_cast<uint32_t>(BlockingCancellationReason::ProcessDied);

struct BlockingWorkProvenance {
	uint64_t processIdentity = 0;
	uint64_t threadIdentity = 0;
	uint64_t imageSequence = 0;
	uint64_t execSequence = 0;
	uint64_t attempt = 0;
	BlockingWorkPhase phase = BlockingWorkPhase::Unspecified;
	BlockingWorkKind kind = BlockingWorkKind::Unspecified;
	// The exact dserver_exec_startup_* phase, when phase is ExecStartup.
	// Bind, Admit and Confirm may share an attempt and native Thread.
	uint32_t startupPhase = 0;
};

enum class BlockingWorkAdmission : uint8_t {
	Accepted,
	Busy,
	Sealed,
	Exhausted,
};

struct BlockingWorkActivity {
	uint64_t outstanding = 0;
	bool sealed = false;
};

// Share one domain with the operations admitted to the same image/admission or
// exact exec attempt. A late accepted callback observes an earlier request on
// its domain even if it missed the Thread's accepted-work cancellation scan.
// Activity counts enrolled callbacks in this domain and its descendants, plus
// temporary ancestor reservations made while descendant admission is pending.
// A shared image parent can aggregate sibling admission epochs. This still
// does not count capture lifetime or native work outside the enrolled lineage,
// and does not prove an entire image quiescent.
// It has no waiting, joining, result-publication or destruction authority.
// An immutable parent lets a phase inherit an attempt's cancellation without
// canceling its sibling phases when only that phase has retired.
class BlockingCancellationDomain {
	static constexpr uint64_t _sealedBit = uint64_t{1} << 63;
	static constexpr uint64_t _pausedBit = uint64_t{1} << 62;
	static constexpr uint64_t _countMask = _pausedBit - 1;
	std::atomic<uint32_t> _reasons{0};
	mutable std::atomic<uint64_t> _activity{0};
	const std::shared_ptr<const BlockingCancellationDomain> _parent;
public:
	BlockingCancellationDomain() = default;
	explicit BlockingCancellationDomain(std::shared_ptr<const BlockingCancellationDomain> parent) noexcept:
		_parent(std::move(parent)) {}
	BlockingCancellationDomain(const BlockingCancellationDomain&) = delete;
	BlockingCancellationDomain& operator=(const BlockingCancellationDomain&) = delete;
	void requestCancellation(BlockingCancellationReason reason) noexcept {
		_reasons.fetch_or(static_cast<uint32_t>(reason), std::memory_order_release);
	}
	uint32_t cancellationReasons() const noexcept {
		auto reasons = _reasons.load(std::memory_order_acquire);
		if (_parent) reasons |= _parent->cancellationReasons();
		return reasons;
	}
	bool cancellationRequested() const noexcept { return cancellationReasons() != 0; }
	BlockingWorkAdmission tryEnroll() const noexcept {
		// Reserve ancestors first: a successful parent seal excludes future
		// descendants. A refused child rolls back only these reservations.
		if (_parent) {
			auto result = _parent->tryEnroll();
			if (result != BlockingWorkAdmission::Accepted) return result;
		}
		auto value = _activity.load(std::memory_order_acquire);
		BlockingWorkAdmission result;
		for (;;) {
			if (value & _pausedBit) { result = BlockingWorkAdmission::Busy; break; }
			if (value & _sealedBit) { result = BlockingWorkAdmission::Sealed; break; }
			if (value == _countMask) { result = BlockingWorkAdmission::Exhausted; break; }
			if (_activity.compare_exchange_weak(value, value + 1,
				std::memory_order_acq_rel, std::memory_order_acquire)) return BlockingWorkAdmission::Accepted;
		}
		if (_parent) _parent->finishEnrolled();
		return result;
	}
	void finishEnrolled() const noexcept {
		// Pair only with a successful enrollment. Cancellation, stack disposal
		// and capture destruction never decrement an accepted callback count.
		auto value = _activity.load(std::memory_order_acquire);
		for (;;) {
			if (!value || (value & (_sealedBit | _pausedBit))) std::terminate();
			if (_activity.compare_exchange_weak(value, value - 1,
				std::memory_order_acq_rel, std::memory_order_acquire)) break;
		}
		if (_parent) _parent->finishEnrolled();
	}
	BlockingWorkActivity activity() const noexcept {
		auto value = _activity.load(std::memory_order_acquire);
		return {value & _countMask, (value & _sealedBit) != 0};
	}
	// Temporary, exclusive admission barrier. A holder can never reopen
	// a permanent seal. Ancestor reservations make descendant races visible.
	class Pause final {
		std::shared_ptr<const BlockingCancellationDomain> _owner;
	public:
		Pause() = default;
		Pause(const Pause&) = delete;
		Pause& operator=(const Pause&) = delete;
		~Pause() { release(); }
		bool acquire(const std::shared_ptr<const BlockingCancellationDomain>& domain) noexcept {
			if (_owner || !domain) return false;
			uint64_t idle = 0;
			if (!domain->_activity.compare_exchange_strong(idle, _pausedBit,
				std::memory_order_acq_rel, std::memory_order_acquire)) return false;
			_owner = domain;
			return true;
		}
		bool holds(const std::shared_ptr<const BlockingCancellationDomain>& domain) const noexcept {
			return _owner && _owner == domain && !_owner.owner_before(domain) && !domain.owner_before(_owner);
		}
		void release() noexcept { finish(0); }
		// Retire a stopped generation without an idle window in which
		// another callback or descendant could acquire a reservation.
		void seal() noexcept { finish(_sealedBit); }
	private:
		void finish(uint64_t next) noexcept {
			if (!_owner) return;
			uint64_t paused = _pausedBit;
			if (!_owner->_activity.compare_exchange_strong(paused, next,
				std::memory_order_acq_rel, std::memory_order_acquire)) std::terminate();
			_owner.reset();
		}
	};

	bool trySealIdle() const noexcept {
		// The idle-to-sealed transition shares the admission
		// atomic. Observing zero alone never prevents another enrollment.
		uint64_t expected = 0;
		return _activity.compare_exchange_strong(expected, _sealedBit,
			std::memory_order_acq_rel, std::memory_order_acquire) || expected == _sealedBit;
	}
};

struct BlockingWorkOptions {
	BlockingWorkProvenance provenance;
	std::shared_ptr<BlockingCancellationDomain> cancellationDomain;
};

struct BlockingWorkControl {
private:
	enum class Enrollment : uint8_t { Unenrolled, Enrolling, Enrolled, Refused, Finished };
	std::atomic<Enrollment> _enrollment{Enrollment::Unenrolled};
public:
	const BlockingWorkProvenance provenance;
	const std::shared_ptr<BlockingCancellationDomain> cancellationDomain;
	std::atomic<BlockingWorkExecution> execution{BlockingWorkExecution::Queued};
	std::atomic<uint32_t> localCancellationReasons{0};
	std::atomic<bool> cancellationObserved{false};

	explicit BlockingWorkControl(BlockingWorkOptions&& options) noexcept:
		provenance(options.provenance), cancellationDomain(std::move(options.cancellationDomain)) {}
	BlockingWorkAdmission tryEnroll() noexcept {
		auto expected = Enrollment::Unenrolled;
		if (!_enrollment.compare_exchange_strong(expected, Enrollment::Enrolling,
			std::memory_order_acq_rel, std::memory_order_acquire)) std::terminate();
		auto result = cancellationDomain ? cancellationDomain->tryEnroll() : BlockingWorkAdmission::Accepted;
		_enrollment.store(result == BlockingWorkAdmission::Accepted ? Enrollment::Enrolled : Enrollment::Refused,
			std::memory_order_release);
		return result;
	}
	void finishEnrolled() noexcept {
		auto expected = Enrollment::Enrolled;
		if (!_enrollment.compare_exchange_strong(expected, Enrollment::Finished,
			std::memory_order_acq_rel, std::memory_order_acquire)) std::terminate();
		if (cancellationDomain) cancellationDomain->finishEnrolled();
	}
	void requestCancellation(BlockingCancellationReason reason) noexcept {
		localCancellationReasons.fetch_or(static_cast<uint32_t>(reason), std::memory_order_release);
	}
	uint32_t cancellationReasons() const noexcept {
		auto reasons = localCancellationReasons.load(std::memory_order_acquire);
		if (cancellationDomain) reasons |= cancellationDomain->cancellationReasons();
		return reasons;
	}
	uint32_t observeCancellation() noexcept {
		auto reasons = cancellationReasons();
		if (reasons) cancellationObserved.store(true, std::memory_order_release);
		return reasons;
	}
};

// Safe to copy, but does not retain the callable or its result captures. A
// request observed at a checkpoint still needs authoritative operation/image
// validation and the caller's existing partial-progress/error rules.
class BlockingCancellation {
	friend class Thread;
	std::shared_ptr<BlockingWorkControl> _control;
	explicit BlockingCancellation(std::shared_ptr<BlockingWorkControl> control) noexcept:
		_control(std::move(control)) {}
public:
	BlockingCancellation() = default;
	uint32_t cancellationReasons() const noexcept {
		return _control ? _control->observeCancellation() : 0;
	}
	bool cancellationRequested() const noexcept { return cancellationReasons() != 0; }
	uint32_t retirementReasons() const noexcept { return cancellationReasons() & blockingRetirementReasons; }
	bool retirementRequested() const noexcept { return retirementReasons() != 0; }
};

// The attachment links and the separate accepted-work links use the Thread's
// native lock. The worker's completion gate protects result/error publication.
// Accepted ownership lasts until the callback has actually returned, including
// when the originating stack has been discarded in the meantime.
struct BlockingWorkState {
	std::shared_ptr<BlockingWorkState> next;
	std::shared_ptr<BlockingWorkState> acceptedNext;
	std::function<void(const BlockingCancellation&)> function;
	std::exception_ptr error;
	std::shared_ptr<BlockingWorkControl> control;
	uint64_t identifier = 0;
	void* stack = nullptr;
	bool attached = false;
};

// Returned only after blocking work completes. A caller moves heap-result
// ownership into the callable and keeps this token until it has copied those
// results. Do not retain it across another microthread suspension. The callable
// is never invoked by this owner, including the legacy captures-only form.
class BlockingCompletion {
	std::function<void()> _captures;
	std::shared_ptr<BlockingWorkState> _work;
	std::function<void(const BlockingCancellation&)> _delivered;
public:
	BlockingCompletion() = default;
	explicit BlockingCompletion(std::function<void()>&& captures) noexcept: _captures(std::move(captures)) {}
	explicit BlockingCompletion(std::shared_ptr<BlockingWorkState>&& work) noexcept: _work(std::move(work)) {
		// The caller has detached the completed work, but the worker may still
		// be draining its queue entry. Keep the control for cancellation and
		// provenance while giving this token sole ownership of the callable.
		if (_work) _delivered.swap(_work->function);
	}
	BlockingCompletion(BlockingCompletion&&) noexcept = default;
	BlockingCompletion& operator=(BlockingCompletion&&) noexcept = default;
	BlockingCompletion(const BlockingCompletion&) = delete;
	BlockingCompletion& operator=(const BlockingCompletion&) = delete;
	uint32_t cancellationReasons() const noexcept {
		return _work ? _work->control->observeCancellation() : 0;
	}
	bool cancellationRequested() const noexcept { return cancellationReasons() != 0; }
	uint32_t retirementReasons() const noexcept { return cancellationReasons() & blockingRetirementReasons; }
	bool retirementRequested() const noexcept { return retirementReasons() != 0; }
	// A value copy remains usable after the completion/capture owner is released.
	BlockingWorkProvenance provenance() const noexcept {
		return _work ? _work->control->provenance : BlockingWorkProvenance{};
	}
};

// A successful submission returns only after the callback returns. Domain
// refusal happens before invocation and retains the callable/control so a
// caller can recheck its selected operation without reading untouched results.
// Release this owner before another microthread suspension. Other submission
// failures and callback exceptions still throw rather than become outcomes.
class BlockingSubmission {
	friend class Thread;
	BlockingWorkAdmission _admission;
	std::shared_ptr<BlockingWorkState> _work;
	BlockingSubmission(BlockingWorkAdmission admission, std::shared_ptr<BlockingWorkState>&& work) noexcept:
		_admission(admission), _work(std::move(work)) {}
public:
	BlockingSubmission(BlockingSubmission&&) noexcept = default;
	BlockingSubmission& operator=(BlockingSubmission&&) noexcept = default;
	BlockingSubmission(const BlockingSubmission&) = delete;
	BlockingSubmission& operator=(const BlockingSubmission&) = delete;
	bool completed() const noexcept { return _work && _admission == BlockingWorkAdmission::Accepted; }
	BlockingWorkAdmission admission() const noexcept { return _admission; }
	// Preserve the throwing interface for unconverted callers and for refused
	// work whose still-current selection has no established guest error. A
	// refusal never transfers captures into an empty successful completion.
	BlockingCompletion completion() && {
		if (!_work) throw std::logic_error("Blocking submission owner has been consumed");
		switch (_admission) {
			case BlockingWorkAdmission::Accepted: return BlockingCompletion(std::move(_work));
			case BlockingWorkAdmission::Busy:
				throw std::system_error(std::make_error_code(std::errc::device_or_resource_busy));
			case BlockingWorkAdmission::Sealed:
				throw std::logic_error("Blocking work domain is permanently sealed");
			case BlockingWorkAdmission::Exhausted:
				throw std::overflow_error("Blocking work domain activity exhausted");
		}
		std::terminate();
	}
};

// Unset fields match any value on this Thread; set fields match exactly. A
// selector for predecessor image work should also select its phase so it does
// not include transition capture/startup sharing the same native Thread.
struct BlockingWorkScope {
	std::optional<uint64_t> processIdentity;
	std::optional<uint64_t> threadIdentity;
	std::optional<uint64_t> imageSequence;
	std::optional<uint64_t> execSequence;
	std::optional<uint64_t> attempt;
	std::optional<BlockingWorkPhase> phase;
	std::optional<BlockingWorkKind> kind;
	std::optional<uint32_t> startupPhase;
	bool matches(const BlockingWorkProvenance& value) const noexcept {
		return (!processIdentity || *processIdentity == value.processIdentity) &&
			(!threadIdentity || *threadIdentity == value.threadIdentity) &&
			(!imageSequence || *imageSequence == value.imageSequence) &&
			(!execSequence || *execSequence == value.execSequence) &&
			(!attempt || *attempt == value.attempt) &&
			(!phase || *phase == value.phase) &&
			(!kind || *kind == value.kind) &&
			(!startupPhase || *startupPhase == value.startupPhase);
	}
};

struct BlockingWorkInfo {
	uint64_t identifier = 0;
	BlockingWorkProvenance provenance;
	BlockingWorkExecution execution = BlockingWorkExecution::Queued;
	bool attached = false;
	uint32_t cancellationReasons = 0;
	bool cancellationObserved = false;
};

struct BlockingWorkCounts {
	uint64_t queued = 0;
	uint64_t running = 0;
	uint64_t completed = 0;
	uint64_t attached = 0;
	uint64_t detached = 0;
	uint64_t cancellationRequested = 0;
	uint64_t cancellationObserved = 0;
	uint64_t accepted() const noexcept { return queued + running + completed; }
	uint64_t outstanding() const noexcept { return queued + running; }
};

struct BlockingWorkSnapshot {
	std::vector<BlockingWorkInfo> entries;
	BlockingWorkCounts counts;
	// Membership is observed under the native lock; execution and cancellation
	// may advance while records are copied. Zero outstanding work is not a seal.
	// Lifetime totals for this Thread, independent of the selected scope.
	uint64_t totalAccepted = 0;
	uint64_t totalCompleted = 0;
};

class BlockingWorkList {
	std::shared_ptr<BlockingWorkState> _active, _retired, _accepted;
	uint64_t _totalAccepted = 0, _totalCompleted = 0;

	static BlockingWorkInfo describe(const BlockingWorkState& work) noexcept {
		BlockingWorkInfo info;
		info.identifier = work.identifier;
		info.provenance = work.control->provenance;
		info.execution = work.control->execution.load(std::memory_order_acquire);
		info.attached = work.attached;
		info.cancellationObserved = work.control->cancellationObserved.load(std::memory_order_acquire);
		info.cancellationReasons = work.control->cancellationReasons();
		return info;
	}
	static void count(BlockingWorkCounts& counts, const BlockingWorkInfo& info) noexcept {
		switch (info.execution) {
			case BlockingWorkExecution::Queued: ++counts.queued; break;
			case BlockingWorkExecution::Running: ++counts.running; break;
			case BlockingWorkExecution::Completed: ++counts.completed; break;
		}
		if (info.attached) ++counts.attached; else ++counts.detached;
		if (info.cancellationReasons) ++counts.cancellationRequested;
		if (info.cancellationObserved) ++counts.cancellationObserved;
	}
public:
	bool canAccept() const noexcept { return _totalAccepted != std::numeric_limits<uint64_t>::max(); }
	void attach(std::shared_ptr<BlockingWorkState> value) noexcept {
		// Admission checks the limit before locking the worker completion gate.
		// Preserve the invariant even if another internal caller omits that check.
		if (!canAccept() || !value || !value->control || value->identifier) std::terminate();
		value->identifier = ++_totalAccepted;
		value->attached = true;
		value->acceptedNext = std::move(_accepted);
		_accepted = value;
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
	// The worker calls this once, after publishing actual callback completion.
	// Return the retired owner for destruction outside the Thread's native lock.
	std::shared_ptr<BlockingWorkState> finishAccepted(BlockingWorkState* selected) noexcept {
		for (auto* slot = &_accepted; *slot; slot = &(*slot)->acceptedNext) {
			if (slot->get() != selected) continue;
			if ((*slot)->control->execution.load(std::memory_order_acquire) != BlockingWorkExecution::Completed)
				std::terminate();
			auto value = std::move(*slot);
			*slot = std::move(value->acceptedNext);
			++_totalCompleted;
			return value;
		}
		return {};
	}
	void retire(BlockingWorkState* selected) noexcept {
		auto value = detach(selected);
		if (!value) return;
		value->control->requestCancellation(BlockingCancellationReason::OriginUnavailable);
		value->next = std::move(_retired);
		_retired = std::move(value);
	}
	void retireStack(void* stack) noexcept {
		for (auto* slot = &_active; *slot;) {
			if ((*slot)->stack != stack) { slot = &(*slot)->next; continue; }
			auto value = std::move(*slot);
			*slot = std::move(value->next);
			value->control->requestCancellation(BlockingCancellationReason::StackRetired);
			value->attached = false;
			value->next = std::move(_retired);
			_retired = std::move(value);
		}
	}
	uint64_t requestCancellation(const BlockingWorkScope& scope, BlockingCancellationReason reason) noexcept {
		uint64_t matched = 0;
		for (auto* value = _accepted.get(); value; value = value->acceptedNext.get()) {
			if (!scope.matches(value->control->provenance)) continue;
			value->control->requestCancellation(reason);
			++matched;
		}
		return matched;
	}
	BlockingWorkCounts counts(const BlockingWorkScope& scope) const noexcept {
		BlockingWorkCounts result;
		for (auto* value = _accepted.get(); value; value = value->acceptedNext.get()) {
			if (scope.matches(value->control->provenance)) count(result, describe(*value));
		}
		return result;
	}
	BlockingWorkSnapshot snapshot(const BlockingWorkScope& scope) const {
		BlockingWorkSnapshot result;
		result.totalAccepted = _totalAccepted;
		result.totalCompleted = _totalCompleted;
		for (auto* value = _accepted.get(); value; value = value->acceptedNext.get()) {
			if (!scope.matches(value->control->provenance)) continue;
			auto info = describe(*value);
			count(result.counts, info);
			result.entries.push_back(std::move(info));
		}
		return result;
	}
	// These helpers release retired attachment owners, never wait for accepted
	// callbacks. Accepted/queue ownership preserves captures until actual return.
	// doWork cannot keep C++ owners across its getcontext/setcontext boundary.
	// The caller already holds mutex. Take the retirement owner before publishing
	// the unlock; never reacquire after a suspension wakes its next native host.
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
