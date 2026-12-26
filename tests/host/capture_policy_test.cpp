// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/capture-policy.hpp>
#include <cstdlib>
#include <string>

using DarlingServer::nonforcingCaptureStatus;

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
	using namespace std::literals;
	constexpr auto canonical = "proc_mem.force_override=never"sv;
	for (auto valid : {"proc_mem.force_override=never\n",
		"quiet proc_mem.force_override=never console=tty0\n",
		"root=\"LABEL=OS Boot\"\tproc_mem.force_override=never -- init arg\n"})
		if (nonforcingCaptureStatus(valid)) std::abort();
	for (auto invalid : {""sv, "quiet\n"sv, canonical,
		"proc_mem.force_override=always\n"sv, "proc_mem.force_override=neverX\n"sv,
		"quiet -- proc_mem.force_override=never\n"sv, "xproc_mem.force_override=never\n"sv,
		"proc_mem.force_override=never proc_mem.force_override=never\n"sv,
		"proc_mem.force_override=never -- proc_mem.force_override=ptrace\n"sv,
		"proc_mem.force_override=never proc_mem.force_override\n"sv,
		"proc_mem.force_override=never proc-mem.force_override=always\n"sv,
		"proc_mem.force-override=ptrace proc_mem.force_override=never\n"sv,
		"proc-mem.force-override=never\n"sv,
		"proc_mem.force_override=never \"proc_mem.force_override=always\"\n"sv,
		"root=\"decoy proc_mem.force_override=never tail\"\n"sv,
		"root=\"unclosed proc_mem.force_override=never\n"sv,
		"proc_mem.force_override=never \"unterminated\n"sv,
		"proc_mem.force_override=never\nsecond line\n"sv,
		"quiet\\ proc_mem.force_override=never\n"sv,
		"quiet 'decoy proc_mem.force_override=never end'\n"sv,
		"quiet \"--\" proc_mem.force_override=never\n"sv,
		"proc_mem.force_override=never root=\"label\"suffix\n"sv,
		"quiet\xff proc_mem.force_override=never\n"sv,
		"quiet\0 proc_mem.force_override=never\n"sv,
		"quiet\r proc_mem.force_override=never\n"sv,
		"quiet\x7f proc_mem.force_override=never\n"sv})
		if (nonforcingCaptureStatus(invalid) != -EOPNOTSUPP) std::abort();

	std::string record(DarlingServer::captureCommandLineLimit - canonical.size() - 1, ' ');
	record += canonical;
	record += '\n';
	if (nonforcingCaptureStatus(record)) std::abort();
	record.insert(0, 1, ' ');
	if (nonforcingCaptureStatus(record) != -E2BIG) std::abort();
}
