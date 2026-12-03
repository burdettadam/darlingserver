#ifndef DARLING_FILESYSTEM_PATH_TEST_SUPPORT
#define DARLING_FILESYSTEM_PATH_TEST_SUPPORT
#include "filesystem_authority_support.hpp"

namespace ComponentTest {
inline void pathNativePrerequisite(const std::string& base) {
	Fixture fixture(base, "path-native-prerequisite");
	fixture.file("regular", "native"); fixture.symlink("link", "regular");
	const auto configuration = volume();
	for (const auto* name : {".", "regular", "link"}) {
		FD descriptor(openat(fixture.root.fd(), name, O_PATH | O_NOFOLLOW | O_CLOEXEC));
		require(descriptor.fd() >= 0, "path prerequisite descriptor");
		Key key; uint64_t mount = 0;
		int error = captureKey(descriptor.fd(), configuration.volume, configuration.generation, key, mount);
		if (error) {
			std::fprintf(stderr, "BLOCKED: path fixture requires actual native opaque handles; subject=%s result=%d\n", name, error);
			std::exit(2);
		}
		check(validKey(key) && mount != 0, std::string("native path prerequisite: ") + name);
	}
}
}
#endif
