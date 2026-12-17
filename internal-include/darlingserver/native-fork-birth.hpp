#pragma once

#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>
#include <sys/types.h>

namespace DarlingServer {

// Coordinate with the temporary stack-hint scanner. Never wait for another
// tracer while holding the registry lock.
class NativeTraceClaim {
	pid_t _tid = -1;
public:
	explicit NativeTraceClaim(pid_t tid);
	~NativeTraceClaim();
	void release() noexcept;
	explicit operator bool() const { return _tid > 0; }
	NativeTraceClaim(const NativeTraceClaim&) = delete;
	NativeTraceClaim& operator=(const NativeTraceClaim&) = delete;
};

// Development-only lifecycle observation. Never supplies a filesystem grant,
// a credential snapshot or a process memory channel.
class NativeForkBirth {
	NativeTraceClaim _claim;
	const pid_t _creator;
	int _creatorFD = -1;
	int _childFD = -1;
	pid_t _child = -1;
	std::mutex _lock;
	std::condition_variable _changed;
	bool _armed = false, _held = false, _ready = false, _done = false, _finished = false;
	int _status = 0;
	std::atomic<bool> _cancel{false};
	NativeForkBirth(pid_t creator);
	int observe() noexcept;
public:
	NativeForkBirth(const NativeForkBirth&) = delete;
	NativeForkBirth& operator=(const NativeForkBirth&) = delete;
	~NativeForkBirth();
	static int arm(pid_t process, pid_t creator, int registeredCreator, std::shared_ptr<NativeForkBirth>& result);
	void cancel() noexcept;
	bool drained();
	int parentReady();
	bool matches(pid_t process, int pidfd);
};

}
