#ifndef _DARLINGSERVER_PREPARED_KERNEL_WORK_HPP_
#define _DARLINGSERVER_PREPARED_KERNEL_WORK_HPP_

#include <functional>
#include <utility>

namespace DarlingServer {
	class Thread;

	// Allocate the callable and this node before taking a resource that needs
	// kernel-context cleanup. Posting transfers its unique owner without any
	// allocation. Only reference/semaphore cleanup belongs on this lane: jobs
	// must not wait for another job queued on the same lane.
	class PreparedKernelWork {
		friend class Thread;
		std::function<void()> _function;
		PreparedKernelWork* _next = nullptr;
	public:
		explicit PreparedKernelWork(std::function<void()> function): _function(std::move(function)) {}
		PreparedKernelWork(const PreparedKernelWork&) = delete;
		PreparedKernelWork& operator=(const PreparedKernelWork&) = delete;
	};
}

#endif
