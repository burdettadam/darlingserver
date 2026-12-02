// Link the real component compiled with selected native declarations absent.
// These are failure-path compile controls, not a runtime capability claim.
#include <darlingserver/filesystem-object.hpp>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <unistd.h>

using namespace DarlingServer::Filesystem;

int main() {
	int fd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) {
		std::perror("BLOCKED: native root control");
		return 2;
	}
	Object object;
	int result = Object::pin(fd, object);
#if defined(EXPECT_PIN_ERROR)
	bool passed = result == -EXPECT_PIN_ERROR && object.descriptor() == -1;
#else
	if (result < 0) {
		std::printf("BLOCKED: native metadata prerequisite: %d\n", result);
		close(fd);
		return 2;
	}
	MountDomain domain;
	result = MountDomain::capture(fd, domain);
#if defined(EXPECT_DOMAIN_ERROR)
	NativeMetadata data{};
	bool passed = result == -EXPECT_DOMAIN_ERROR && domain.root().descriptor() == -1 &&
		object.metadata(data) == 0 && !data.mountRootKnown;
#else
	if (result < 0) {
		std::printf("BLOCKED: native mount prerequisite: %d\n", result);
		close(fd);
		return 2;
	}
	Object output;
	bool passed = domain.openAt(domain.root(), ".", FinalSymlink::Follow, output) ==
		-EXPECT_OPEN_ERROR && output.descriptor() == -1;
#endif
#endif
	passed = passed && fcntl(fd, F_GETFD) >= 0;
	close(fd);
	std::printf("%s: unavailable declarations return the required error and preserve references\n",
		passed ? "PASS" : "FAIL");
	return passed ? 0 : 1;
}
