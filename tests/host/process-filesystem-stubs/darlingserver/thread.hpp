#pragma once
#include <array>
#include <atomic>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <sys/types.h>
#include <darlingserver/prepared-kernel-work.hpp>
#include <darlingserver/blocking-work.hpp>
#include <darlingserver/observed-lock.hpp>
extern std::atomic<unsigned> lockedReleases;
namespace DarlingServer {
class Process;
class Thread {
public:
	mutable ObservedMutex _rwlock{true};
	std::weak_ptr<Process> _process;
	std::shared_ptr<Process> process() const { return _process.lock(); }
	bool _registeredWithProcess = false;
	bool _dead = false, _releaseScheduled = false;
	void* _dtapeThread = this;
	uint64_t nativeNamespaceID = 1, identity = 11;
	pid_t nativeID = 1901;
	pid_t id() const { return nativeID; }
	uint64_t nsid() const { return nativeNamespaceID; }
	uint64_t eternalID() const { return identity; }
	static std::unique_ptr<PreparedKernelWork> prepareKernelCleanup(std::function<void()> work);
	static void postKernelCleanup(std::unique_ptr<PreparedKernelWork> work) noexcept;
#if PROCESS_FILESYSTEM_CONTROLLED_WORKER
	static BlockingCompletion runBlocking(std::function<void()> work);
	static void checkBlockingSubmission();
#else
	// Admission-only component fixtures have no RPC microthread to suspend.
	// The description suite separately supplies its owned native worker seam.
	static BlockingCompletion runBlocking(std::function<void()> work) {
		work(); return BlockingCompletion(std::move(work));
	}
#endif
	// Preserve the production token/capture lifetime across the existing
	// explicit synchronous or owned-native-worker seam. This adapter does not
	// model microthread admission; blocking_offload exercises that real path.
	static BlockingCompletion runBlocking(BlockingWorkOptions options,
		std::function<void(const BlockingCancellation&)> function) {
		return std::move(submitBlocking(std::move(options), std::move(function))).completion();
	}
	static BlockingSubmission submitBlocking(BlockingWorkOptions options,
		std::function<void(const BlockingCancellation&)> function) {
		auto state = std::make_shared<BlockingWorkState>();
		state->control = std::make_shared<BlockingWorkControl>(std::move(options));
		state->function = std::move(function);
		std::function<void()> work = [state] {
			state->control->execution.store(BlockingWorkExecution::Running, std::memory_order_release);
			BlockingCancellation cancellation(state->control);
			try { state->function(cancellation); }
			catch (...) {
				state->control->finishEnrolled();
				state->control->execution.store(BlockingWorkExecution::Completed, std::memory_order_release);
				throw;
			}
			state->control->finishEnrolled();
			state->control->execution.store(BlockingWorkExecution::Completed, std::memory_order_release);
		};
#if PROCESS_FILESYSTEM_CONTROLLED_WORKER
		// Injected pre-submission errors happen before domain enrollment. This
		// component seam does not model native std::thread launch failure.
		checkBlockingSubmission();
#endif
		const auto admission = state->control->tryEnroll();
		if (admission != BlockingWorkAdmission::Accepted) return BlockingSubmission(admission, std::move(state));
		auto completed = runBlocking(std::move(work));
		return BlockingSubmission(admission, std::move(state));
	}
	static void runPrepared(std::unique_ptr<PreparedKernelWork> work) {
		// Each fixture slot owns one detached node, never an intrusive chain.
		if (!work || work->_next) std::terminate();
		work->_function();
	}
};

// Bounded scheduler seam for the real fork snapshot's prepared task release.
// Posting performs no allocation and draining occurs after native locks exit.
inline std::array<std::unique_ptr<PreparedKernelWork>, 32> preparedCleanup;
inline std::unique_ptr<PreparedKernelWork> Thread::prepareKernelCleanup(std::function<void()> work) {
	return std::make_unique<PreparedKernelWork>(std::move(work));
}
inline void Thread::postKernelCleanup(std::unique_ptr<PreparedKernelWork> work) noexcept {
	if (processLockDepth || threadLockDepth || credentialLockDepth) ++lockedReleases;
	for (auto& slot : preparedCleanup) if (!slot) { slot = std::move(work); return; }
	std::terminate();
}
inline void drainPreparedCleanup() {
	for (auto& slot : preparedCleanup) if (slot) Thread::runPrepared(std::move(slot));
}
}
