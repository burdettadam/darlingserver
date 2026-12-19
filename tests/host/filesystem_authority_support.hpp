#ifndef DARLING_FILESYSTEM_AUTHORITY_TEST_SUPPORT
#define DARLING_FILESYSTEM_AUTHORITY_TEST_SUPPORT
#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/filesystem-object.hpp>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace ComponentTest {
using DarlingServer::FD;
using namespace DarlingServer::Filesystem;
using namespace DarlingServer::Filesystem::Records;
inline unsigned checks = 0, failures = 0, cases = 0;
inline void check(bool result, const std::string& label) {
	++checks; if (!result) ++failures;
	std::printf("%s: %s\n", result ? "PASS" : "FAIL", label.c_str()); std::fflush(stdout);
}
inline void require(bool condition, const char* label) {
	if (!condition) { std::fprintf(stderr, "BLOCKED: fixture %s (errno=%d: %s)\n", label, errno, strerror(errno)); std::exit(2); }
}
inline void okay(int result, const char* label) {
	if (result) { std::fprintf(stderr, "FAIL: required operation %s returned %d\n", label, result); throw std::runtime_error(label); }
}
inline ComponentVolume volume(bool readonly = false) {
	ComponentVolume result{}; result.volume[0] = 0xa1; result.generation[0] = 0x72; result.generation[31] = 0x39;
	result.readOnly = readonly; return result;
}
inline Metadata metadata(Kind kind, uint32_t uid = 101, uint32_t gid = 201, uint16_t mode = 0644) {
	return Metadata{kind, uid, gid, mode, 1};
}
inline OperationCredentials credentials(uint32_t uid = 101, uint32_t gid = 201) {
	return OperationCredentials{uid, uid, gid, gid, {}, 0022};
}
inline std::vector<uint8_t> bytes(const std::string& value) { return {value.begin(), value.end()}; }
inline std::string nativeRead(int directory, const std::string& name) {
	FD fd(openat(directory, name.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC)); require(fd.fd() >= 0, "read native file");
	char data[4096]; ssize_t count = pread(fd.fd(), data, sizeof(data), 0); require(count >= 0, "read native contents");
	return {data, static_cast<size_t>(count)};
}
inline struct stat nativeStat(int directory, const std::string& name) {
	struct stat value{}; require(fstatat(directory, name.c_str(), &value, AT_SYMLINK_NOFOLLOW) == 0, "native stat"); return value;
}
inline RecordedStatus status(FilesystemAuthority& authority, const RecordedReference& reference) {
	RecordedStatus value{}; okay(authority.status(reference, value), "recorded status"); return value;
}
inline std::string read(FilesystemAuthority& authority, const RecordedReference& reference) {
	std::vector<uint8_t> value; okay(authority.read(reference, 0, 4096, value), "recorded read"); return {value.begin(), value.end()};
}
inline std::shared_ptr<const Object> retainObject(int directory, const char* path) {
	FD fd(openat(directory, path, O_PATH | O_NOFOLLOW | O_CLOEXEC));
	require(fd.fd() >= 0, "open declared object");
	auto object = std::make_shared<Object>();
	okay(Object::pin(fd.fd(), *object), "retain declared object");
	return object;
}

struct Fixture {
	std::string path;
	FD directory, root, stage, store, hidden;
	std::vector<ExplicitSeed> seed;
	Fixture(const std::string& base, const std::string& label, Metadata rootMetadata = metadata(Kind::Directory, 0, 42, 0777)) {
		path = base + "/case-" + std::to_string(++cases) + "-" + label;
		require(mkdir(path.c_str(), 0700) == 0, "new private case");
		directory = FD(open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		require(directory.fd() >= 0, "case descriptor");
		for (const char* name : {"data", "stage", "store", "hidden"}) require(mkdirat(directory.fd(), name, 0700) == 0, "private siblings");
		root = FD(openat(directory.fd(), "data", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		stage = FD(openat(directory.fd(), "stage", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		store = FD(openat(directory.fd(), "store", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		hidden = FD(openat(directory.fd(), "hidden", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		require(root.fd() >= 0 && stage.fd() >= 0 && store.fd() >= 0 && hidden.fd() >= 0, "private component descriptors");
		seed.push_back({"", rootMetadata});
	}
	void file(const std::string& name, const std::string& value, Metadata record = metadata(Kind::Regular), mode_t mode = 0600) {
		FD fd(openat(root.fd(), name.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode));
		require(fd.fd() >= 0, "create fixed native file");
		require(::write(fd.fd(), value.data(), value.size()) == static_cast<ssize_t>(value.size()), "populate fixed native file");
		require(fchmod(fd.fd(), mode) == 0, "native fixture mode");
		seed.push_back({name, record});
	}
	void dir(const std::string& name, Metadata record = metadata(Kind::Directory, 101, 201, 0755)) {
		require(mkdirat(root.fd(), name.c_str(), 0700) == 0, "fixed native directory"); seed.push_back({name, record});
	}
	void symlink(const std::string& name, const std::string& target, Metadata record = metadata(Kind::Symlink, 101, 201, 0777)) {
		require(symlinkat(target.c_str(), root.fd(), name.c_str()) == 0, "fixed native symlink"); seed.push_back({name, record});
	}
	void alias(const std::string& source, const std::string& name, Metadata record = metadata(Kind::Regular)) {
		require(linkat(root.fd(), source.c_str(), root.fd(), name.c_str(), 0) == 0, "fixed native hardlink"); seed.push_back({name, record});
	}
	int admit(FilesystemAuthority& output, std::shared_ptr<Faults> faults = {}, ComponentVolume config = volume()) {
		return FilesystemAuthority::seedDevelopment(root.fd(), stage.fd(), store.fd(), config, seed, std::move(faults), output);
	}
	int resume(FilesystemAuthority& output, std::shared_ptr<Faults> faults = {}, ComponentVolume config = volume()) {
		return FilesystemAuthority::resumeDevelopment(root.fd(), stage.fd(), store.fd(), config, std::move(faults), output);
	}
};
struct OneFault : Faults {
	FaultPoint selected = FaultPoint::RecordWrite;
	bool armed = false;
	unsigned hits = 0;
	int at(FaultPoint point) noexcept override {
		if (armed && point == selected) { armed = false; ++hits; return -EIO; }
		return 0;
	}
	void arm(FaultPoint point) { selected = point; armed = true; hits = 0; }
};
inline int finish(const char* name) {
	std::printf("%s: %u/%u controls passed\n", name, checks - failures, checks);
	return failures ? 1 : checks ? 0 : 2;
}
}
#endif
