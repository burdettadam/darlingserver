// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/utility.hpp>
#include <algorithm>
#include <array>
#include <charconv>
#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <linux/magic.h>
#include <string_view>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <vector>

namespace DarlingServer::NativeProcessIdentity {
// Allow the complete supplementary group list and room to observe EOF.
inline constexpr size_t statusCapacity = 1024 * 1024 + 1;
// Shared with protected startup. Inputs are independent launch selections,
// never values adopted from the observed process or an incoming request.
inline int statusNumbers(std::string_view text, std::vector<uint64_t>& output, int base) {
	while (!text.empty()) {
		while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
		if (text.empty()) break;
		uint64_t value = 0;
		auto parsed = std::from_chars(text.data(), text.data() + text.size(), value, base);
		if (parsed.ec != std::errc() || parsed.ptr == text.data() ||
			(parsed.ptr != text.data() + text.size() && *parsed.ptr != ' ' && *parsed.ptr != '\t')) return -EPROTO;
		text.remove_prefix(parsed.ptr - text.data());
		if (output.size() == 65536) return -E2BIG;
		output.push_back(value);
	}
	return 0;
}

template<class Groups>
inline int credentials(std::string_view remaining, uint64_t uid, uint64_t gid, const Groups& groups) {
	const std::string_view keys[] = {"Uid:", "Gid:", "Groups:", "CapInh:", "CapPrm:", "CapEff:", "CapAmb:"};
	std::array<bool, 7> found{};
	while (!remaining.empty()) {
		size_t end = remaining.find('\n');
		if (end == std::string_view::npos) return -EPROTO;
		auto line = remaining.substr(0, end); remaining.remove_prefix(end + 1);
		for (size_t index = 0; index < found.size(); ++index) {
			if (line.substr(0, keys[index].size()) != keys[index]) continue;
			if (found[index]) return -EPROTO;
			found[index] = true; std::vector<uint64_t> numbers;
			int error = statusNumbers(line.substr(keys[index].size()), numbers, index < 3 ? 10 : 16);
			if (error) return error;
			if (index < 2) {
				uint64_t expected = index ? gid : uid;
				if (numbers.size() != 4 || !std::all_of(numbers.begin(), numbers.end(),
					[expected](uint64_t actual) { return actual == expected; })) return -EPERM;
			} else if (index == 2) {
				if (numbers.size() != groups.size() ||
					!std::equal(numbers.begin(), numbers.end(), groups.begin())) return -EPERM;
			} else if (numbers.size() != 1 || numbers[0]) return -EPERM;
		}
	}
	return std::all_of(found.begin(), found.end(), [](bool value) { return value; }) ? 0 : -EPROTO;
}

inline int matchNamespace(int processDirectory, const char* entry, int selectedNamespace) {
	FD current(openat(processDirectory, entry, O_RDONLY | O_CLOEXEC));
	if (current.fd() < 0) return -errno;
	struct stat actual{}, expected{};
	struct statfs actualFs{}, expectedFs{};
	if (fstat(current.fd(), &actual) || fstat(selectedNamespace, &expected) ||
		fstatfs(current.fd(), &actualFs) || fstatfs(selectedNamespace, &expectedFs)) return -errno;
	return actualFs.f_type == NSFS_MAGIC && expectedFs.f_type == NSFS_MAGIC &&
		actual.st_dev == expected.st_dev && actual.st_ino == expected.st_ino ? 0 : -ESTALE;
}

inline int matchUserNamespace(int processDirectory, int selectedNamespace) {
	return matchNamespace(processDirectory, "ns/user", selectedNamespace);
}
}
