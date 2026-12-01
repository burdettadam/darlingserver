#pragma once
#include <functional>

namespace DarlingServer {
	struct Thread { static void kernelAsync(std::function<void()> work); };
}
