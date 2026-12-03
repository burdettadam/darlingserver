// The exact production kernelSync body, with deterministic native synchronization
// stand-ins. The wait stand-in models an allowed spurious wake/predicate retry.
// On the old path, stop before notify_all would touch a destroyed stack object.
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <functional>
#include <mutex>
#include <stdexcept>
#include <thread>

namespace SyncLifetime {
static std::atomic<bool> notified{false}, destroyed{false};
static thread_local bool notifier = false;
static std::thread worker;
namespace Types {
using std::function;
using std::logic_error;
using std::exception_ptr;
using std::current_exception;
using std::rethrow_exception;
class mutex {
	std::mutex native;
public:
	void lock() { native.lock(); }
	void unlock() {
		native.unlock();
		if (notifier && !notified) {
			const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
			while (!destroyed && std::chrono::steady_clock::now() < until) std::this_thread::yield();
			if (destroyed) {
				std::puts("OBSERVED caller destroyed completion state before notifier's final access");
				std::fflush(stdout);
				std::_Exit(86); // Do not invoke a member on the destroyed condition variable.
			}
		}
	}
};
template<class Mutex> class unique_lock: public std::unique_lock<Mutex> {
public:
	using std::unique_lock<Mutex>::unique_lock;
};
template<class Mutex> unique_lock(Mutex&) -> unique_lock<Mutex>;
class condition_variable {
public:
	~condition_variable() { destroyed = true; }
	void notify_all() noexcept { notified = true; }
	template<class Lock, class Predicate> void wait(Lock& lock, Predicate predicate) {
		while (!predicate()) {
			lock.unlock();
			std::this_thread::yield();
			lock.lock();
		}
	}
};
}
namespace DarlingServer {
struct Thread {
	static void* currentThread() { return nullptr; }
	static void kernelAsync(std::function<void()> function) {
		worker = std::thread([function = std::move(function)] {
			notifier = true;
			function();
		});
	}
	static void kernelSync(std::function<void()>);
};
}
#define std Types
#include KERNEL_SYNC_INC
#undef std
}

int kernelSyncLifetimeControl() {
	bool ran = false;
	SyncLifetime::DarlingServer::Thread::kernelSync([&] { ran = true; });
	SyncLifetime::worker.join();
	return ran && SyncLifetime::notified && SyncLifetime::destroyed ? 0 : 1;
}
