#pragma once
#include <shared_mutex>
extern thread_local unsigned processLockDepth, threadLockDepth, credentialLockDepth;
namespace DarlingServer {
struct ObservedMutex {
	std::shared_mutex mutex;
	bool thread = false;
	explicit ObservedMutex(bool threadLock = false): thread(threadLock) {}
	unsigned& depth() { return thread ? threadLockDepth : processLockDepth; }
	void lock() { mutex.lock(); ++depth(); }
	void unlock() { --depth(); mutex.unlock(); }
	bool try_lock() { if (!mutex.try_lock()) return false; ++depth(); return true; }
	void lock_shared() { mutex.lock_shared(); ++depth(); }
	void unlock_shared() { --depth(); mutex.unlock_shared(); }
	bool try_lock_shared() { if (!mutex.try_lock_shared()) return false; ++depth(); return true; }
};
}
