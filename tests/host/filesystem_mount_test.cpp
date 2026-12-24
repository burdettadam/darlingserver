#include <darlingserver/filesystem-path-resolver.hpp>
#include "filesystem_mount_support.hpp"
#include <csignal>

using namespace ComponentTest;

namespace {
void mounted(const std::string& base) {
	Fixture image(base, "image"), user(base, "users"), other(base, "etc");
	image.dir("private"); image.dir("private/users"); image.dir("etc");
	image.file("private/packaged", "lower"); image.symlink("users", "private/users");
	user.file("account", "record"); user.alias("account", "alias");
	user.symlink("config", "/etc/config"); user.symlink("up", "../packaged");
	other.file("config", "config");
	const auto ordinary = credentials(), admin = credentials(0, 0);
	constexpr auto follow = PathFinalSymlink::Follow;
	FilesystemAuthority lower, accounts, config;
	okay(image.admit(lower, {}, volume(true)), "immutable fixture");
	okay(lower.bindReadonlyGuestDevice(87), "image reporting");
	okay(admitWritable(other, config, 0xb3), "second writable volume");
	std::optional<uint64_t> number;
	for (bool restart : {false, true}) {
		okay(admitWritable(user, accounts, 0xb2, restart), "admit or resume users");
		{
			PathContext original, joined;
			okay(PathContext::create(lower, original), "base context");
			RecordedReference parent, point, etc, regular;
			okay(lower.lookup(original.root(), "private", ordinary, parent), "base directory");
			okay(lower.lookup(parent, "users", ordinary, point), "base placeholder");
			okay(lower.lookup(parent, "packaged", ordinary, regular), "base regular");
			okay(lower.lookup(original.root(), "etc", ordinary, etc), "sibling placeholder");
			check(original.withWritableMount(original.root(), accounts, joined) == -EBUSY, "cannot cover root");
			check(original.withWritableMount(regular, accounts, joined) == -ENOTDIR, "cannot cover file");
			check(original.withWritableMount(parent, accounts, joined) == -ENOTEMPTY, "cannot hide image children");
			check(original.withWritableMount(point, lower, joined) == -EOPNOTSUPP, "cannot attach unreported writer");
			okay(original.withWritableMount(point, accounts, joined), "attach users");
			check(joined.withWritableMount(point, config, joined) == -EBUSY, "only one volume per directory");
			check(joined.withWritableMount(etc, accounts, joined) == -EBUSY, "only one parent per volume");
			okay(joined.withWritableMount(etc, config, joined), "attach sibling without changing earlier context");
			PathResolver resolver(joined);
			PathSelection directory;
			okay(resolver.resolve("/users/", ordinary, {}, directory), "mount through lower symlink");
			check(accounts.owns(directory.object) && !directory.hasNamedLeaf(), "root has no mutable base name");
			PathContext cwd;
			okay(joined.withCurrentDirectory(directory.object, ordinary, cwd), "mounted cwd");
			PathResolver local(cwd);
			RecordedReference held;
			okay(local.open("alias", ordinary, DataAccess::Read, follow, held), "open from mounted cwd");
			auto owner = joined.authorityFor(held);
			check(read(owner, held) == "record", "routed data");
			RecordedStatus observed;
			check(PathResolver(original).status("/users/account", ordinary, follow, observed) == -ENOENT &&
				!original.authorityFor(held).owns(held), "old context cannot reach new volume");
			okay(resolver.status("account", ordinary, follow, observed, &directory.object), "mounted dirfd");
			check(observed.metadata.uid == (restart ? 501u : 101u) && observed.metadata.gid == (restart ? 20u : 201u)
				&& observed.logicalLinks == 2 && observed.writableFileNumber && observed.key == status(owner, held).key,
				"path and open alias agree across restart");
			if (!restart) {
				number = observed.writableFileNumber;
				check(local.chown("account", ordinary, 501, 20, follow) == -EPERM, "no ownership grant from traversal");
				okay(local.chown("account", admin, 501, 20, follow), "publish owner on selected volume");
			}
			const auto heldStatus = status(owner, held);
			check(heldStatus.metadata.uid == 501 && heldStatus.metadata.gid == 20 && heldStatus.writableFileNumber == number,
				"held alias observes durable uid, gid and file number");
			okay(local.status("up", ordinary, follow, observed), "relative symlink climbs back onto image");
			check(observed.key == status(lower, regular).key, "dotdot returns actual parent of mount");
			okay(local.status("config", ordinary, follow, observed), "absolute symlink crosses to sibling");
			check(observed.key.volume[0] == 0xb3, "sibling authority selected");
			std::string literal;
			okay(local.readlink("config", ordinary, literal), "literal link stays on source volume");
			check(literal == "/etc/config" && !local.access("config", ordinary, R_OK), "readlink and access");
			check(local.link("account", nullptr, "/etc/new", nullptr, admin, follow) == -EXDEV &&
				local.rename("account", nullptr, "/etc/new", nullptr, admin) == -EXDEV, "cross-volume namespace mutations refuse");
			check(resolver.remove("/private/users", admin, true) == -EBUSY &&
				resolver.rename("/etc", nullptr, "/gone", nullptr, admin) == -EBUSY, "mountpoints resist removal");
			check(local.chmod("../packaged", admin, 0666, follow) == -EROFS, "image stays immutable");
			RecordedReference data;
			okay(local.create("tmp", ordinary, Kind::Regular, 0600, "", DataAccess::ReadWrite, data), "create on mounted parent");
			okay(local.truncate("tmp", ordinary, 4, follow), "truncate on mounted parent");
			okay(local.rename("tmp", nullptr, "/users/tmp2", nullptr, ordinary), "rename on same volume");
			okay(local.remove("tmp2", ordinary, false), "remove on same volume");
			okay(resolver.chmod("/users", admin, 0700, follow), "tighten mounted root");
			check(local.access("..", ordinary, F_OK) == -EACCES, "cannot climb out without search");
			okay(resolver.chmod("/users", admin, 0777, follow), "restore mounted root");
			check(accounts.close() == -EBUSY, "mount snapshot retains authority");
		}
		okay(accounts.close(), "release and verify mounted users store");
	}
	okay(config.close(), "release second store");
	okay(lower.close(), "release image");
}
}
int main(int argc, char** argv) {
	alarm(60);
	if (argc != 2) return 2;
	try { mounted(argv[1]); }
	catch (const std::exception& e) { std::fprintf(stderr, "FAIL: %s\n", e.what()); return 1; }
	return finish("filesystem_mount");
}
