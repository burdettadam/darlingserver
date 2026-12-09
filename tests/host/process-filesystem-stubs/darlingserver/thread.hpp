#pragma once
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <sys/types.h>
#include <darlingserver/prepared-kernel-work.hpp>
#include <darlingserver/blocking-work.hpp>
#include <darlingserver/observed-lock.hpp>
namespace DarlingServer {
class Thread {
public:
	mutable ObservedMutex _rwlock{true};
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
#else
	// Admission-only component fixtures have no RPC microthread to suspend.
	// The description suite separately supplies its owned native worker seam.
	static BlockingCompletion runBlocking(std::function<void()> work) {
		work(); return BlockingCompletion(std::move(work));
	}
#endif
	static void runPrepared(std::unique_ptr<PreparedKernelWork> work) {
		// Each fixture slot owns one detached node, never an intrusive chain.
		if (!work || work->_next) std::terminate();
		work->_function();
	}
};
}
