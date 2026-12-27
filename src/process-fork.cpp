#include <darlingserver/process.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/fork-reservation.hpp>
#include <cerrno>
#include <mutex>

int DarlingServer::Process::tryCaptureForkCredentials(std::shared_ptr<const ForkCredentials>& output,
	const std::shared_ptr<Thread>& caller) {
	output.reset();
	// Declare retained filesystem ownership before the lock: capture failure
	// and credential contention must retire it only after that lock releases.
	std::shared_ptr<const Filesystem::ProcessState> filesystem;
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock<decltype(caller->_rwlock)> threadLock;
	if (caller) {
		threadLock = std::shared_lock(caller->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
	} else {
		lock.lock();
	}
	if (_dead || !_dtapeTask) return -ESRCH;
	if (int error = _captureDevelopmentFilesystemForForkLocked(filesystem, caller); error) return error;
	// The native lock freezes both the selected task and the supplementary
	// groups. Only a non-suspending task-lock attempt is allowed inside it.
	auto groups = _groups;
	auto parent = shared_from_this();
	auto task = _dtapeTask;
	const auto memoryMode = _memoryMode;
	if (!dtape_task_try_lock_credentials(task)) return -EAGAIN;
	dtape_fork_credentials_t values;
	bool tainted;
	dtape_task_copy_fork_credentials_locked(task, &values, &tainted);
	dtape_task_unlock_credentials(task);
	// Native exit can race the task copy before the registry observes death.
	// Recheck outside the task lock, before retaining or publishing anything.
	if (int error = _filesystemAdmissionStatusLocked(); error) return error;
	if (threadLock.owns_lock()) threadLock.unlock();
	// The Process lock still pins the selected task. Prepare release ownership
	// before retaining it, so every later allocation failure has a nonthrowing
	// kernel-context cleanup path and keeps this exact parent context alive.
	auto cleanup = Thread::prepareKernelCleanup([task, parent] { dtape_task_release(task); });
	dtape_task_retain(task);
	lock.unlock();

	// shared_ptr invokes this deleter even if allocating its control block
	// fails. Moving and posting the prepared job require no new allocation.
	std::shared_ptr<dtape_task_t> retained(task, [work = std::move(cleanup)](dtape_task_t*) mutable noexcept {
		Thread::postKernelCleanup(std::move(work));
	});
	output = std::make_shared<const ForkCredentials>(ForkCredentials{
		values, std::move(groups), tainted, std::move(retained), std::move(parent), std::move(filesystem), memoryMode
	});
	return 0;
}
