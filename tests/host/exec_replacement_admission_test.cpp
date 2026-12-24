// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/exec-replacement-admission.hpp>
#include <cstdio>

using DarlingServer::replacementCaptureAdmission;

int main() {
	// Exhaust all 16 combinations. The non-selected route retains its existing
	// credential checks; this predicate never grants an exec or a credential.
	for (int bits = 0; bits < 16; ++bits) {
		const bool selected = bits & 1;
		const bool x64 = bits & 2;
		const bool capture = bits & 4;
		const bool lifetime = bits & 8;
		const int expected = !selected ? 0 :
			(!x64 || !capture) ? -EOPNOTSUPP :
			!lifetime ? -ESRCH : 0;
		if (replacementCaptureAdmission(selected, x64, capture, lifetime) != expected) {
			std::fprintf(stderr, "replacement admission mismatch: %d\n", bits);
			return 1;
		}
	}
	std::puts("PASS: all 16 replacement capture admission combinations");
}
