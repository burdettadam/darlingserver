#ifndef _DARLINGSERVER_NATIVE_GENERATION_TRANSITION_HPP_
#define _DARLINGSERVER_NATIVE_GENERATION_TRANSITION_HPP_

#include <cerrno>
#include <cstdlib>
#include <new>

namespace DarlingServer::Detail {

// Internal ordering shared with the explicit native-state model in the tests.
// The fixed native adapters are local to the directory and Composefs factories;
// this template cannot create a capture permit or a captured generation.
// Once a mutating operation has been attempted, failure is terminal. In
// particular, it must never return to startup's legacy privilege-drop path.
template<class Operations>
int captureWithNativeTransition(Operations& operations) {
	int error = 0;
	bool mutationStarted = false;
	int (Operations::*const steps[])() = {
		&Operations::setSupplementaryGroups,
		&Operations::setGroupIds,
		&Operations::setEffectiveUser,
		&Operations::restrictCapabilities,
		&Operations::confineEmptyProcess,
		&Operations::verifyPrepared,
		&Operations::capture,
		&Operations::verifyPrepared,
		&Operations::commitUserIds,
		&Operations::clearCapabilities,
		&Operations::verifyFinal,
		&Operations::restoreSignals,
	};
	try {
		error = operations.preflight();
		if (!error) error = operations.blockSignals();
		if (!error) {
			mutationStarted = true;
			for (auto step : steps) {
				error = (operations.*step)();
				if (error) break;
			}
		}
	} catch (const std::bad_alloc&) { error = -ENOMEM; }
	catch (...) { error = -EIO; }
	if (error && mutationStarted) {
		operations.retire();
		operations.terminate(error);
		// An adapter violating the terminal contract must not fall through.
		std::abort();
	}
	return error;
}

}
#endif
