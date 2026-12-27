// Compile the actual Process memory helpers and use real Linux process_vm_*v
// calls against this test's own mappings. Only Process identity and logging
// infrastructure are supplied by the existing lightweight host fixture.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include <darlingserver/logging.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>
#include <array>
#include <cerrno>
#include "../../internal-include/darlingserver/blocking-work.hpp"
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace DarlingServer {
struct Process {
	mutable std::shared_mutex _rwlock;
	std::shared_ptr<BlockingCancellationDomain> _blockingImageLifetime = std::make_shared<BlockingCancellationDomain>();
	bool _dead = false;
	SupervisorMemoryMode _memoryMode = SupervisorMemoryMode::WriteOnly;
	std::shared_ptr<const RetainedImageMemory> _imageMemory;
	uint64_t _execImageSequence = 0;
	uint64_t eternalID() const { return 42; }
	pid_t id() const { return getpid(); }
	pid_t nsid() const { return getpid(); }

	bool _readOrWriteMemory(bool, uintptr_t, void*, size_t, int*) const;
	bool readMemory(uintptr_t, void*, size_t, int* = nullptr) const;
	bool writeMemory(uintptr_t, const void*, size_t, int* = nullptr) const;
};

class RetainedImageReadMemoryFixture {
public:
	static std::shared_ptr<const RetainedImageReadMemory> reader(SupervisorCaptureBinding binding) {
		std::shared_ptr<const RetainedImageReadMemory> result;
		if (RetainedImageReadMemory::prepare(FD(open("/proc/self/mem", O_RDONLY | O_CLOEXEC)),
			FD(static_cast<int>(syscall(SYS_pidfd_open, getpid(), 0))), binding, result)) return {};
		return result;
	}
};
class RetainedImageMemoryFixture {
public:
	static std::shared_ptr<const RetainedImageMemory> image(uint64_t sequence = 0) {
		auto read = RetainedImageReadMemoryFixture::reader({sequence ? 2u : 1u, getpid(), 42, sequence});
		if (!read) return {};
		return std::shared_ptr<const RetainedImageMemory>(new RetainedImageMemory(
			FD(open("/proc/self/mem", O_WRONLY | O_CLOEXEC)),
			FD(static_cast<int>(syscall(SYS_pidfd_open, getpid(), 0))), 42, sequence,
			SupervisorMemoryMode::IndependentReadWrite, std::move(read)));
	}
};
}

#include PROCESS_MEMORY_INC

static int checks, failures;
#define CHECK(condition, message) do { \
	bool passed = !!(condition); \
	++checks; \
	std::printf("%s %s\n", passed ? "PASS" : "FAIL", message); \
	if (!passed) ++failures; \
} while (0)

int main() {
	alarm(10);
	long pageSize = sysconf(_SC_PAGESIZE);
	if (pageSize < 32) return 1;
	auto* mapping = static_cast<unsigned char*>(mmap(nullptr, pageSize * 2,
		PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
	if (mapping == MAP_FAILED || mprotect(mapping + pageSize, pageSize, PROT_NONE) < 0) {
		std::perror("FAIL memory fixture");
		return 1;
	}
	std::memset(mapping, 0x2a, pageSize);
	DarlingServer::Process process;
	std::array<unsigned char, 32> buffer{};
	int error = -1;
	CHECK(process.readMemory(reinterpret_cast<uintptr_t>(mapping), buffer.data(), buffer.size(), &error) && error == 0,
		"complete read succeeds and clears the error");
	CHECK(buffer.front() == 0x2a && buffer.back() == 0x2a, "complete read copies the payload");
	buffer.fill(0x6b);
	CHECK(process.writeMemory(reinterpret_cast<uintptr_t>(mapping), buffer.data(), buffer.size(), &error) && error == 0,
		"complete write succeeds and clears the error");
	CHECK(std::memcmp(mapping, buffer.data(), buffer.size()) == 0, "complete write copies the payload");

	// Both calls cross from an accessible page into the inaccessible page.
	// Establish a positive short result with the real syscalls, so a platform
	// returning only -1 cannot falsely qualify the short-transfer regression.
	auto* boundary = mapping + pageSize - 8;
	struct iovec local{buffer.data(), 16}, remote{boundary, 16};
	CHECK(process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == 8,
		"fixture produces a positive short Linux read");
	buffer.fill(0);
	errno = EDOM;
	CHECK(!process.readMemory(reinterpret_cast<uintptr_t>(boundary), buffer.data(), 16, &error) && error == EFAULT,
		"short read fails with EFAULT instead of accepting a partial object");
	CHECK(buffer[0] == 0x2a && buffer[7] == 0x2a && buffer[8] == 0,
		"short read can modify the copied prefix");
	buffer.fill(0x4d);
	CHECK(process_vm_writev(getpid(), &local, 1, &remote, 1, 0) == 8,
		"fixture produces a positive short Linux write");
	buffer.fill(0x7e);
	errno = EDOM;
	CHECK(!process.writeMemory(reinterpret_cast<uintptr_t>(boundary), buffer.data(), 16, &error) && error == EFAULT,
		"short write fails with EFAULT");
	CHECK(boundary[0] == 0x7e && boundary[7] == 0x7e, "failed write does not promise rollback of its prefix");

	uintptr_t inaccessible = reinterpret_cast<uintptr_t>(mapping + pageSize);
	CHECK(!process.readMemory(inaccessible, buffer.data(), 1, &error) && error == EFAULT,
		"fully inaccessible read preserves Linux EFAULT");
	CHECK(!process.writeMemory(inaccessible, buffer.data(), 1, &error) && error == EFAULT,
		"fully inaccessible write preserves Linux EFAULT");
	CHECK(process.readMemory(inaccessible, buffer.data(), 0, &error) && error == 0,
		"zero-length read succeeds without touching the address");
	CHECK(process.writeMemory(inaccessible, buffer.data(), 0, &error) && error == 0,
		"zero-length write succeeds without touching the address");
	CHECK(!process.readMemory(reinterpret_cast<uintptr_t>(boundary), buffer.data(), 16),
		"short read is rejected without an error-output pointer");
	CHECK(!process.writeMemory(reinterpret_cast<uintptr_t>(boundary), buffer.data(), 16),
		"short write is rejected without an error-output pointer");
	process._memoryMode = DarlingServer::SupervisorMemoryMode::IndependentReadWrite;
	CHECK(!process.readMemory(reinterpret_cast<uintptr_t>(mapping), buffer.data(), 1, &error) && error == ESTALE,
		"missing paired reader cannot use ambient process_vm access");
	CHECK(!process.writeMemory(reinterpret_cast<uintptr_t>(mapping), buffer.data(), 1, &error) && error == ESTALE,
		"missing paired writer cannot use ambient process_vm access");
	process._imageMemory = DarlingServer::RetainedImageMemoryFixture::image(1);
	CHECK(!process.readMemory(reinterpret_cast<uintptr_t>(mapping), buffer.data(), 1, &error) && error == ESTALE,
		"stale image bundle cannot supply a read");
	process._imageMemory = DarlingServer::RetainedImageMemoryFixture::image();
	CHECK(bool(process._imageMemory), "paired image fixture prepared");
	CHECK(process.readMemory(reinterpret_cast<uintptr_t>(mapping), buffer.data(), 1, &error) && error == 0,
		"paired reader uses its retained image");
	buffer[0] = 0x61;
	CHECK(process.writeMemory(reinterpret_cast<uintptr_t>(mapping), buffer.data(), 1, &error) && error == 0 && mapping[0] == 0x61,
		"paired writer uses the existing nonforcing delivery path");
	CHECK(process.readMemory(inaccessible, buffer.data(), 0, &error) && error == 0,
		"paired zero-length read succeeds");
	CHECK(process.writeMemory(inaccessible, buffer.data(), 0, &error) && error == 0,
		"paired zero-length write succeeds");
	CHECK(munmap(mapping + pageSize, pageSize) == 0, "paired partial-transfer fixture has an unmapped second page");
	CHECK(!process.readMemory(reinterpret_cast<uintptr_t>(boundary), buffer.data(), 16, &error) && error == EFAULT,
		"paired short read remains a complete-transfer failure");
	CHECK(!process.writeMemory(reinterpret_cast<uintptr_t>(boundary), buffer.data(), 16, &error) && error == EFAULT,
		"paired short write remains a complete-transfer failure");
	CHECK(!process.readMemory(UINTPTR_MAX, buffer.data(), 1, &error) && error == EOVERFLOW,
		"paired read rejects native offset overflow");
	CHECK(!process.writeMemory(UINTPTR_MAX, buffer.data(), 1, &error) && error == EOVERFLOW,
		"paired write rejects native offset overflow");
	process._memoryMode = static_cast<DarlingServer::SupervisorMemoryMode>(-1);
	CHECK(!process.readMemory(reinterpret_cast<uintptr_t>(mapping), buffer.data(), 1, &error) && error == ESTALE,
		"invalid internal mode cannot select ambient access");
	process._memoryMode = DarlingServer::SupervisorMemoryMode::IndependentReadWrite;
	CHECK(process._blockingImageLifetime->trySealIdle(), "all completed and failed transfers released their enrollments");
	CHECK(!process.readMemory(reinterpret_cast<uintptr_t>(mapping), buffer.data(), 1, &error) && error == EBUSY,
		"a sealed image refuses new reads");
	CHECK(!process.writeMemory(reinterpret_cast<uintptr_t>(mapping), buffer.data(), 1, &error) && error == EBUSY,
		"a sealed image refuses new writes");
	process._dead = true;
	CHECK(!process.readMemory(reinterpret_cast<uintptr_t>(mapping), buffer.data(), 1, &error) && error == ESRCH,
		"dead-process read remains ESRCH");
	CHECK(!process.writeMemory(reinterpret_cast<uintptr_t>(mapping), buffer.data(), 1, &error) && error == ESRCH,
		"dead-process write remains ESRCH");
	CHECK(munmap(mapping, pageSize * 2) == 0, "private mapping is released");
	alarm(0);
	std::printf("PROCESS_MEMORY_RESULT checks=%d failures=%d\n", checks, failures);
	return failures != 0;
}
