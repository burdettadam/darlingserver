// Link the actual StackPool implementation. Child isolation releases cached
// mappings at process exit; this test does not claim pool-destruction support.
#include <darlingserver/stack-pool.hpp>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <new>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static bool refuseAllocation = false;
void* operator new(std::size_t size) {
	if (refuseAllocation) throw std::bad_alloc();
	if (void* value = std::malloc(size ? size : 1)) return value;
	throw std::bad_alloc();
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, std::size_t) noexcept { std::free(value); }

static bool boundedReturn(unsigned capacity, bool guards) {
	const size_t pageSize = sysconf(_SC_PAGESIZE);
	DarlingServer::StackPool pool(capacity, pageSize * 2, guards);
	std::array<DarlingServer::StackPool::Stack, 9> stacks;
	for (unsigned index = 0; index <= capacity; ++index) pool.allocate(stacks[index]);
	void* excess = stacks[capacity].base;
	void* cached = capacity ? stacks[0].base : nullptr;
	refuseAllocation = true;
	for (unsigned index = 0; index <= capacity; ++index) {
		pool.free(stacks[index]);
		if (stacks[index]) return false;
	}
	unsigned char resident = 0;
	errno = 0;
	if (mincore(excess, pageSize, &resident) != -1 || errno != ENOMEM) return false;
	if (cached && mincore(cached, pageSize, &resident) != 0) return false;
	// Reuse also stays within the preallocated cache; zero-cache allocation
	// obtains and returns a mapping without creating a vector allocation.
	pool.allocate(stacks[0]);
	pool.free(stacks[0]);
	refuseAllocation = false;
	return !stacks[0];
}

static bool isolated(unsigned capacity, bool guards) {
	std::fflush(nullptr);
	const pid_t child = fork();
	if (child < 0) return false;
	if (!child) {
		alarm(3);
		std::set_terminate([] { std::_Exit(73); });
		bool passed = false;
		try { passed = boundedReturn(capacity, guards); }
		catch (...) { refuseAllocation = false; }
		std::_Exit(passed ? 0 : 1);
	}
	int status = 0;
	pid_t waited;
	do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
	return waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int main() {
	unsigned failures = 0;
	for (unsigned capacity : {0u, 1u, 8u}) {
		for (bool guards : {false, true}) {
			bool passed = isolated(capacity, guards);
			if (!passed) ++failures;
			std::printf("%s cache=%u guards=%u returns and reuses stacks without C++ allocation; excess mapping is unmapped\n",
				passed ? "PASS" : "FAIL", capacity, guards);
		}
	}
	std::printf("STACK_POOL_RESULT checks=6 failures=%u\n", failures);
	return failures ? 1 : 0;
}
