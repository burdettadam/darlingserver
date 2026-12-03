#pragma once
#include <functional>
#include <memory>
#include <darlingserver/prepared-kernel-work.hpp>

namespace DarlingServer {
	struct Thread {
		static void kernelAsync(std::function<void()> work);
		static std::unique_ptr<PreparedKernelWork> prepareKernelCleanup(std::function<void()> work);
		static void postKernelCleanup(std::unique_ptr<PreparedKernelWork> work) noexcept;
		static void runPrepared(std::unique_ptr<PreparedKernelWork> work);
	};
}
