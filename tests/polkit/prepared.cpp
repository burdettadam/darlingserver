// SPDX-License-Identifier: GPL-3.0-or-later
// Disposable VM observer only. No child creation, enrollment or launch reply.
#include <darlingserver/guest-runtime.hpp>

using namespace DarlingServer;

class PreparationObserver final : public SupervisorService::RuntimeIntake {
public:
	int run() {
		gid_t group;
		if (start(group) || group != 1000) return 1;
		const auto* selected = owner->initialSelection();
		if (!selected || !selected->matchesLauncher(1000, 1000)) return 2;
		const auto until = NativeWorkContext::Clock::now() + std::chrono::seconds(15);
		for (int i = 0; i < 2; ++i) {
			if (prepare(until) || *owner || !owner->hasInputs() || owner->retireIfStopped())
				return 7;
			// Claim the request on the same loop as production. An unused
			// claim must withdraw exactly once and leave the next request clean.
			{
				DirectCaller claim(*this, DirectCaller::Profile::Observed);
				if (!claim || DirectCaller(*this)) return 9;
			}
			if (owner->hasInputs() || owner->withdrawPrepared() != -ENODATA)
				return 8;
		}
		return 0;
	}
};

int main() {
	return PreparationObserver().run();
}
