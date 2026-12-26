// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/capture-policy.hpp>
#include <cstdlib>
#include <sstream>
static int status(const char* text) {
	std::istringstream input(text);
	return DarlingServer::nonforcingCaptureStatus(input);
}
int main() {
	using DarlingServer::SupervisorCaptureBinding;
	for (const uint64_t identity : {uint64_t(0), uint64_t(71), UINT64_MAX}) {
		for (const uint32_t format : {1u, 2u, 3u}) {
			for (const uint64_t sequence : {0u, 7u}) {
				SupervisorCaptureBinding binding{format, 19, identity, sequence};
				bool initial = identity == 71 && format == 1 && sequence == 0;
				bool replacement = identity == 71 && format == 2 && sequence == 7;
				if (binding.initialFor(19) != initial || binding.replacementFor(19, identity) != replacement ||
					binding.initialFor(21) || binding.replacementFor(21, identity) ||
					binding.replacementFor(19, 72)) std::abort();
			}
		}
	}
	if (status("quiet proc_mem.force_override=never console=tty0\n")) std::abort();
	for (const auto* invalid : {"", "proc_mem.force_override=always", "proc_mem.force_override=neverX",
		"quiet -- proc_mem.force_override=never", "xproc_mem.force_override=never",
		"proc_mem.force_override=never proc_mem.force_override=never",
		"proc_mem.force_override=never proc_mem.force_override=ptrace"})
		if (status(invalid) != -EOPNOTSUPP) std::abort();
}
