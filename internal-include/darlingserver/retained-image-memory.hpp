#ifndef _DARLINGSERVER_RETAINED_IMAGE_MEMORY_HPP_
#define _DARLINGSERVER_RETAINED_IMAGE_MEMORY_HPP_

#include <darlingserver/utility.hpp>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace DarlingServer {
class Process;
class RetainedImageMemoryFixture;

// One retained native address space for the owned anonymous-memory fixture.
// There is deliberately no production capture/import factory. A Process ID,
// guest address, ordinary memory FD or successful probe cannot enable a route.
// General destination/provider admission remains a separate prerequisite.
class RetainedImageMemory {
	friend class Process;
	friend class RetainedImageMemoryFixture;
	struct Delivery {
		size_t transferred = 0;
		int error = 0;
	};
	FD _memory;
	const uint64_t _processIdentity;
	const uint64_t _imageSequence;
	RetainedImageMemory(FD memory, uint64_t processIdentity, uint64_t imageSequence):
		_memory(std::move(memory)), _processIdentity(processIdentity), _imageSequence(imageSequence) {}
	bool matches(uint64_t processIdentity, uint64_t imageSequence) const noexcept {
		return _memory.fd() >= 0 && _processIdentity == processIdentity && _imageSequence == imageSequence;
	}
	// The caller retains this immutable, private source until the single native
	// transfer returns. No automatic retry or numeric-PID reopening is allowed.
	Delivery deliver(uintptr_t address, const std::vector<uint8_t>& bytes) const noexcept;

public:
	~RetainedImageMemory() = default;
	RetainedImageMemory(const RetainedImageMemory&) = delete;
	RetainedImageMemory& operator=(const RetainedImageMemory&) = delete;
};
}
#endif
