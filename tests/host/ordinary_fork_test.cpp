#include <darlingserver/ordinary-fork.hpp>
#include <cstdio>
#include <sys/syscall.h>
#include <unistd.h>
#include <fcntl.h>

using Table = DarlingServer::OrdinaryForks;
struct Wake final : Table::Wake {
	unsigned count = 0;
	void signal() noexcept override { ++count; }
};

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #expr); return 1; } } while (0)

int main() {
	auto first = std::make_shared<Wake>();
	auto second = std::make_shared<Wake>();
	auto a = Table::Witness{1, 100, std::make_shared<int>(1)};
	auto b = Table::Witness{1, 200, std::make_shared<int>(2)};
	auto otherDevice = Table::Witness{2, 100, std::make_shared<int>(1)};
	Table::Witness probe = a;
	int fake = open("/dev/null", O_RDONLY | O_CLOEXEC);
	CHECK(fake >= 0 && probe.capture(fake, b.pin) == -EOPNOTSUPP && probe.matches(a));
	close(fake);
	int native = syscall(SYS_pidfd_open, getpid(), 0);
	CHECK(native >= 0);
	int rc = probe.capture(native, b.pin);
	CHECK(rc == 0 || (rc == -EOPNOTSUPP && probe.matches(a)));
	std::printf("native pidfd capture=%d\n", rc);
	close(native);

	{
		Table supervised;
		const uint64_t operation = (uint64_t{1} << 63) | 1;
		auto waiting = std::make_shared<Wake>();
		CHECK(supervised.adoptSupervised(0, operation) == -EINVAL);
		CHECK(supervised.adoptSupervised(10, 1) == -EINVAL);
		CHECK(!supervised.adoptSupervised(10, operation));
		CHECK(supervised.adoptSupervised(10, operation) == -EALREADY);
		CHECK(supervised.complete(operation, 101) == -ESRCH);
		CHECK(supervised.wait(20, operation, 101, a, waiting) == -ESRCH);
		CHECK(supervised.wait(10, operation, 101, a, waiting) == -EINPROGRESS);
		CHECK(supervised.bind(operation, 102, a) == -ESRCH);
		CHECK(supervised.bind(operation, 101, b) == -ESRCH);
		CHECK(!supervised.bind(operation, 101, a));
		CHECK(!supervised.complete(operation, 101) && waiting->count == 1);
		CHECK(!supervised.finish(10, operation, waiting, false));
		CHECK(supervised.wait(10, operation, 101, a, waiting) == -ESRCH);
	}
	uint64_t x, y, old;
	{
		Table operations;
		CHECK(!operations.prepare(10, x) && !operations.prepare(20, y) && x && y && x != y);
		CHECK(operations.wait(20, x, 101, a, first) == -ESRCH);
		CHECK(operations.wait(10, x, 101, a, first) == -EINPROGRESS);
		CHECK(operations.wait(20, y, 102, b, second) == -EINPROGRESS);
		CHECK(operations.bind(x, 101, otherDevice) == -ESRCH);
		CHECK(operations.bind(x, 102, a) == -ESRCH);
		CHECK(!operations.bind(y, 102, b));
		CHECK(!operations.complete(y, 102) && second->count == 1 && first->count == 0);
		CHECK(operations.complete(y, 102) == -EALREADY);
		CHECK(!operations.finish(20, y, second, false));
		CHECK(operations.finish(10, x, first, true) == -EINTR);
		CHECK(operations.wait(10, x, 101, b, first) == -ESRCH);
		CHECK(!operations.bind(x, 101, a));
		CHECK(!operations.complete(x, 101) && first->count == 0);
		CHECK(!operations.wait(10, x, 101, a, first));
		CHECK(operations.wait(10, x, 101, a, first) == -ESRCH);

		// Child check-in precedes its parent's first wait.
		CHECK(!operations.prepare(10, x));
		CHECK(!operations.bind(x, 101, a) && !operations.complete(x, 101));
		CHECK(operations.wait(10, x, 101, b, first) == -ESRCH);
		CHECK(!operations.wait(10, x, 101, a, first));

		// pidfd readiness before registration cannot grant a success.
		CHECK(!operations.prepare(10, x));
		CHECK(operations.wait(10, x, 101, a, first) == -EINPROGRESS);
		CHECK(operations.finish(10, x, first, false) == -ESRCH);
		CHECK(operations.bind(x, 101, a) == -ESRCH);

		CHECK(!operations.prepare(10, x));
		CHECK(operations.cancel(20, x) == -ESRCH);
		CHECK(!operations.cancel(10, x));
		CHECK(operations.bind(x, 101, a) == -ESRCH);
		CHECK(!operations.prepare(10, x) && !operations.bind(x, 101, a));
		CHECK(!operations.cancel(10, x) && operations.complete(x, 101) == -ESRCH);
		CHECK(!operations.prepare(10, x) && !operations.bind(x, 101, a));
		CHECK(!operations.complete(x, 101) && !operations.cancel(10, x));
		CHECK(operations.wait(10, x, 101, a, first) == -ESRCH);
		CHECK(!operations.prepare(10, old));
		CHECK(operations.wait(10, old, 101, a, first) == -EINPROGRESS);
	}
	// Parent exec/death retires the whole table and wakes only armed waiters.
	Table replacement;
	CHECK(first->count == 1 && second->count == 1);
	CHECK(!replacement.prepare(10, x) && x != old);
	CHECK(replacement.bind(old, 101, a) == -ESRCH);
	CHECK(replacement.finish(10, old, first, false) == -ESRCH);
	CHECK(replacement.complete(x, 101) == -ESRCH);
	CHECK(!replacement.cancel(10, x));
	std::puts("PASS: reverse fork completion, interruption, exit, cancellation and image retirement");
}
