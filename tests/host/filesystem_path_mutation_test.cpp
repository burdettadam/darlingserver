#include <darlingserver/filesystem-path-resolver.hpp>
#include "filesystem_path_support.hpp"
#include <csignal>

using namespace ComponentTest;

namespace {
constexpr auto follow = PathFinalSymlink::Follow;
constexpr auto literal = PathFinalSymlink::Retain;

std::vector<uint8_t> stored(const Fixture& fixture) {
	FD file(openat(fixture.store.fd(), "records", O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
	require(file.fd() >= 0, "open entire record checkpoint");
	struct stat state{};
	require(fstat(file.fd(), &state) == 0 && state.st_size > 0 && state.st_size < 65536, "bounded checkpoint size");
	std::vector<uint8_t> result(static_cast<size_t>(state.st_size));
	size_t offset = 0;
	while (offset < result.size()) {
		ssize_t count = pread(file.fd(), result.data() + offset, result.size() - offset, static_cast<off_t>(offset));
		require(count > 0, "read exact checkpoint"); offset += static_cast<size_t>(count);
	}
	return result;
}
bool absent(const Fixture& fixture, const char* path) {
	struct stat ignored{};
	return fstatat(fixture.root.fd(), path, &ignored, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
}
PathSelection select(PathResolver& resolver, const std::string& path, const OperationCredentials& user) {
	PathSelection selected;
	okay(resolver.resolve(path, user, {literal, MissingFinal::Reject, CredentialBasis::Effective}, selected), "select named object");
	return selected;
}

void ordinary(const std::string& base, ComponentVolume configuration) {
	Fixture f(base, "ordinary-mutations"); f.dir("work"); f.file("work/data", "DATA");
	f.alias("work/data", "work/alias"); f.symlink("prefix", "work");
	f.symlink("data-link", "work/data"); f.symlink("dangling", "missing-target");
	f.symlink("directory-link", "work"); f.symlink("loop", "loop");
	f.symlink("long-prefix", std::string(4080, '/') + "work");
	FilesystemAuthority a; okay(f.admit(a, {}, configuration), "ordinary authority");
	auto owner = credentials(), super = credentials(0, 0);
	{
		PathContext context; okay(PathContext::create(a, context), "ordinary context"); PathResolver p(context);
		RecordedReference created, invalid;
		check(p.create("prefix/new", owner, Kind::Regular, 0666, "", DataAccess::ReadWrite, created) == 0,
			"exclusive creation follows prefix link through shared resolver");
		okay(a.write(created, owner, 0, bytes("NEW")), "write new data");
		auto newKey = status(a, created).key;
		check(nativeRead(f.root.fd(), "work/new") == "NEW" && status(a, created).metadata.mode == 0644 &&
			status(a, created).metadata.uid == owner.effectiveUid && status(a, created).metadata.gid == 201,
			"creation shares actual data, explicit owner/parent group and umask accounting");
		check(p.create("dangling", owner, Kind::Regular, 0600, "", DataAccess::Read, created) == -EEXIST &&
			status(a, created).key == newKey && absent(f, "missing-target"), "exclusive creation refuses a literal dangling link without output changes");
		check(p.create("dangling/", owner, Kind::Directory, 0700, "", DataAccess::Read, created) == -EEXIST &&
			absent(f, "missing-target"), "mkdir-like creation never follows a final dangling link with a slash");
		check(p.create("work/newdir///", owner, Kind::Directory, 0777, "", DataAccess::Read, created) == 0 &&
			status(a, created).metadata.mode == 0755, "directory creation accepts trailing slash with the selected parent");
		check(p.create("work/not-directory/", owner, Kind::Regular, 0600, "", DataAccess::Read, created) == -ENOENT &&
			absent(f, "work/not-directory"), "regular creation cannot satisfy a missing trailing directory");
		check(p.create("work/link", owner, Kind::Symlink, 0777, "../data-link", DataAccess::Read, created) == 0,
			"symbolic link creation preserves literal target input");
		std::string linkTarget; okay(p.readlink("work/link", owner, linkTarget), "read created link");
		check(linkTarget == "../data-link", "created link target is not normalized");
		check(p.create("/absolute", owner, Kind::Regular, 0600, "", DataAccess::Read, created, &invalid) == 0,
			"absolute creation ignores invalid relative descriptor");
		check(p.create("relative", owner, Kind::Regular, 0600, "", DataAccess::Read, created, &invalid) == -EBADF,
			"relative creation validates the supplied directory reference");
		check(p.create("", owner, Kind::Regular, 0600, "", DataAccess::Read, created) == -ENOENT &&
			p.create("/", owner, Kind::Directory, 0700, "", DataAccess::Read, created) == -EEXIST,
			"empty and already-existing root creation refuse");
		check(p.create("work/data/child", owner, Kind::Regular, 0600, "", DataAccess::Read, created) == -ENOTDIR &&
			p.create("missing/child", owner, Kind::Regular, 0600, "", DataAccess::Read, created) == -ENOENT &&
			p.create("loop/child", owner, Kind::Regular, 0600, "", DataAccess::Read, created) == -ELOOP,
			"creation preserves nondirectory, missing and looping prefix refusals");
		check(p.create(std::string("bad\0name", 8), owner, Kind::Regular, 0600, "", DataAccess::Read, created) == -EINVAL &&
			p.create(std::string(256, 'n'), owner, Kind::Regular, 0600, "", DataAccess::Read, created) == -ENAMETOOLONG,
			"namespace selector preserves string and component bounds");
		check(p.create("long-prefix/12345678901", owner, Kind::Regular, 0600, "", DataAccess::Read, created) == 0,
			"prefix expansion plus literal leaf admits exactly 4096 bytes");
		check(p.create("long-prefix/123456789012", owner, Kind::Regular, 0600, "", DataAccess::Read, created) == -ENAMETOOLONG &&
			absent(f, "work/123456789012"), "namespace selection reserves final leaf bytes in the shared expansion budget");

		check(p.link("data-link", nullptr, "literal-alias", nullptr, owner, literal) == 0,
			"explicit literal link source links the symbolic-link object");
		check(p.link("data-link", nullptr, "data-alias", nullptr, owner, follow) == 0,
			"explicit follow link source links the final regular object");
		auto linkState = select(p, "data-link", owner), linkAlias = select(p, "literal-alias", owner);
		check(status(a, linkState.object).key == status(a, linkAlias.object).key && status(a, linkState.object).logicalLinks == 2,
			"literal hardlink aliases share the same symbolic-link record");
		check(p.link("work/data", nullptr, "dangling", nullptr, owner, follow) == -EEXIST &&
			p.link("work/data", nullptr, "missing/", nullptr, owner, follow) == -ENOTDIR &&
			p.link("work", nullptr, "directory-alias", nullptr, owner, follow) == -EPERM,
			"link destinations stay exclusive and directory hardlinks remain refused");
		check(p.link("data-link", nullptr, "reject-alias", nullptr, owner, PathFinalSymlink::Reject) == -ELOOP,
			"explicit link-source no-follow refusal remains distinct from literal linking");
		check(p.link("/work/data", &invalid, "/absolute-linked", &invalid, owner, follow) == 0 &&
			p.rename("/absolute-linked", &invalid, "/absolute-renamed", &invalid, owner) == 0 &&
			p.remove("/absolute-renamed", owner, false, &invalid) == 0,
			"all absolute namespace operands ignore invalid relative-directory arguments");
		check(p.remove("work/data", owner, false, &invalid) == -EBADF &&
			p.rename("work/data", &invalid, "bad-descriptor", nullptr, owner) == -EBADF &&
			p.link("work/data", nullptr, "bad-descriptor", &invalid, owner, follow) == -EBADF,
			"relative source and destination operands validate their own directory arguments");
		check(p.rename("literal-alias", nullptr, "renamed-link", nullptr, owner) == 0 &&
			S_ISLNK(nativeStat(f.root.fd(), "renamed-link").st_mode) && nativeRead(f.root.fd(), "work/data") == "DATA",
			"rename changes a final symbolic-link name without changing target data");
		check(p.rename("directory-link/", nullptr, "bad-rename", nullptr, owner) == -ENOTDIR &&
			p.remove("directory-link/", owner, true) == -ENOTDIR && !absent(f, "work"),
			"trailing namespace symlinks cannot retarget rename or removal");
		check(p.rename("work/newdir", nullptr, "absent-directory/", nullptr, owner) == -ENOENT &&
			!absent(f, "work/newdir") && absent(f, "absent-directory"), "rename trailing destination requires an existing directory");
		check(p.rename("work/newdir", nullptr, "work/moveddir", nullptr, owner) == 0 &&
			p.remove("work/moveddir/", owner, true) == 0, "directory rename and trailing directory removal use actual namespace operations");
		check(p.rename(".", nullptr, "bad-dot", nullptr, owner) == -EINVAL &&
			p.remove(".", owner, true) == -EINVAL && p.remove("/", owner, true) == -EBUSY,
			"dot and root are not converted into mutable leaf names");
		check(p.remove("work", owner, true) == -ENOTEMPTY && p.remove("work/data", owner, true) == -ENOTDIR &&
			p.remove("work", owner, false) == -EISDIR, "remove preserves kind and nonempty-directory checks");

		check(p.chmod("data-link", owner, 0600, follow) == 0 && p.chmod("data-link", owner, 0600, literal) == -EOPNOTSUPP,
			"mode mutation shares final-follow and literal-link support limits");
		RecordedStatus dataState; okay(p.status("data-alias", owner, literal, dataState), "alias mode");
		check(dataState.metadata.mode == 0600, "mode change is visible through a hardlink alias");
		check(p.chown("data-link", super, 303, std::nullopt, literal) == 0 &&
			status(a, linkState.object).metadata.uid == 303 && dataState.metadata.uid == 101,
			"literal ownership change affects the link record only");
		check(p.chown("data-link", super, 404, 505, follow) == 0,
			"follow ownership change targets the selected regular object");
		okay(p.status("work/alias", super, literal, dataState), "shared owner");
		check(dataState.metadata.uid == 404 && dataState.metadata.gid == 505,
			"ownership change is coherent across data aliases");
		check(p.truncate("data-link", owner, 2, follow) == -EACCES,
			"pathname truncate rechecks current effective write permission");
		check(p.truncate("data-link", super, 2, follow) == 0 && nativeRead(f.root.fd(), "work/alias") == "DA",
			"pathname truncate changes actual data through the existing accounted write route");
		check(p.truncate("work", super, 0, follow) == -EISDIR &&
			p.truncate("data-link", super, 0, literal) == -EOPNOTSUPP,
			"truncate cannot fabricate a directory or literal-link data descriptor");
		RecordedReference held; okay(p.open("work/new", owner, DataAccess::ReadWrite, follow, held), "open before unlink");
		check(p.remove("work/new", owner, false) == 0 && status(a, held).logicalLinks == 0 && read(a, held) == "NEW",
			"unlink leaves an already-admitted data reference usable");
		okay(a.write(held, owner, 0, bytes("OLD")), "write removed data");
		check(read(a, held) == "OLD" && absent(f, "work/new"), "retained writes never recreate a removed name");
		check(p.remove("renamed-link", owner, false) == 0 && status(a, linkState.object).logicalLinks == 1,
			"literal unlink updates link accounting without deleting its other name");
		check(a.state() == ComponentState::ActiveDevelopment && FilesystemAuthority::productionActivationStatus() == -EOPNOTSUPP,
			"ordinary refused paths preserve development state without production activation");
	}
	okay(a.close(), "ordinary clean close");
	FilesystemAuthority resumed; okay(f.resume(resumed, {}, configuration), "ordinary resume");
	{
		PathContext context; okay(PathContext::create(resumed, context), "resumed context"); PathResolver p(context);
		RecordedStatus state; okay(p.status("work/alias", super, literal, state), "resumed record");
		check(state.metadata.uid == 404 && state.metadata.gid == 505 && state.nativeSize == 2 && absent(f, "work/new"),
			"clean resume preserves namespace, data size and shared metadata together");
	}
	okay(resumed.close(), "resumed close");
}

void retainedParents(const std::string& base, ComponentVolume configuration) {
	Fixture f(base, "retained-mutations"); f.dir("ancestor"); f.dir("ancestor/work"); f.file("ancestor/work/source", "SOURCE");
	FilesystemAuthority a; okay(f.admit(a, {}, configuration), "retained authority"); auto owner = credentials(), super = credentials(0, 0);
	{
		PathContext root; okay(PathContext::create(a, root), "root context"); PathResolver absolute(root);
		auto ancestor = select(absolute, "ancestor", owner), directory = select(absolute, "ancestor/work", owner);
		PathContext cwd; okay(root.withCurrentDirectory(directory.object, owner, cwd), "select retained cwd"); PathResolver relative(cwd);
		okay(a.chmod(ancestor.object, owner, 0000), "revoke ancestor search");
		RecordedReference output;
		check(a.create(directory.object, "legacy", owner, Kind::Regular, 0600, "", DataAccess::Read, output) == -EACCES,
			"legacy create retains conservative whole-ancestry policy");
		check(relative.create("created", owner, Kind::Regular, 0666, "", DataAccess::ReadWrite, output) == 0,
			"relative cwd creation does not re-search an untraversed ancestor");
		okay(a.write(output, owner, 0, bytes("CREATE")), "populate retained creation");
		check(absolute.create("dirfd-created", owner, Kind::Regular, 0600, "", DataAccess::Read, output, &directory.object) == 0,
			"relative dirfd creation also uses retained parent object");
		check(absolute.create("ancestor/work/denied", owner, Kind::Regular, 0600, "", DataAccess::Read, output) == -EACCES,
			"absolute traversal still searches the denied ancestor");
		check(relative.link("source", nullptr, "alias", nullptr, owner, follow) == 0 &&
			relative.rename("alias", nullptr, "renamed", nullptr, owner) == 0 && relative.remove("renamed", owner, false) == 0,
			"relative link rename and removal share retained-parent mutation routes");
		check(relative.chmod("created", owner, 0600, follow) == 0 && relative.truncate("created", owner, 3, follow) == 0,
			"relative metadata and data operations avoid unnecessary ancestor traversal");
		okay(a.rename(ancestor.object, "work", root.root(), "moved", super), "move retained directory");
		check(relative.create("after-move", owner, Kind::Directory, 0700, "", DataAccess::Read, output) == 0 &&
			!absent(f, "moved/after-move") && absent(f, "ancestor/work"), "cwd mutations follow retained object after a managed directory rename");
		okay(a.chmod(directory.object, owner, 0555), "revoke current parent write");
		auto before = stored(f);
		check(relative.create("revoked", owner, Kind::Regular, 0600, "", DataAccess::Read, output) == -EACCES &&
			relative.remove("source", owner, false) == -EACCES && stored(f) == before,
			"retained references cannot cache a parent write grant across credential or mode changes");
		okay(a.chmod(directory.object, owner, 0755), "restore parent write");
		check(relative.rename("source", nullptr, "/absolute-moved", nullptr, owner) == 0 && absent(f, "moved/source"),
			"one rename can combine retained relative source and absolute destination");
		okay(a.chmod(ancestor.object, owner, 0755), "restore unrelated ancestor");
		check(a.state() == ComponentState::ActiveDevelopment, "expected permission refusals do not poison retained operation state");
	}
	okay(a.close(), "retained clean close");
}

void staleSelections(const std::string& base, ComponentVolume configuration) {
	Fixture f(base, "stale-selections"); f.file("source", "OLD"); f.file("replacement", "NEW");
	f.file("target", "TARGET"); f.file("target-replacement", "REPLACEMENT");
	FilesystemAuthority a; okay(f.admit(a, {}, configuration), "stale authority"); auto owner = credentials();
	{
		PathContext context; okay(PathContext::create(a, context), "stale context"); PathResolver p(context);
		auto source = select(p, "source", owner), target = select(p, "target", owner);
		okay(a.rename(context.root(), "replacement", context.root(), "source", owner), "replace selected source");
		auto before = stored(f); RecordedReference empty;
		check(a.removeRetained(source.parent, source.name, source.object, owner, false) == -ESTALE &&
			stored(f) == before && nativeRead(f.root.fd(), "source") == "NEW", "selected remove refuses a replaced source before any mutation");
		check(a.linkRetained(source.parent, source.name, source.object, context.root(), "bad-link", owner) == -ESTALE &&
			stored(f) == before && absent(f, "bad-link"), "selected link refuses a replaced source before creating an alias");
		check(a.renameRetained(source.parent, source.name, source.object, target.parent, target.name, target.object, owner) == -ESTALE &&
			stored(f) == before && nativeRead(f.root.fd(), "target") == "TARGET", "selected rename cannot retarget a replaced source");
		source = select(p, "source", owner);
		okay(a.rename(context.root(), "target-replacement", context.root(), "target", owner), "replace selected destination");
		before = stored(f);
		check(a.renameRetained(source.parent, source.name, source.object, target.parent, target.name, target.object, owner) == -ESTALE &&
			stored(f) == before && nativeRead(f.root.fd(), "target") == "REPLACEMENT", "selected rename refuses a replaced destination before mutation");
		check(a.renameRetained(source.parent, source.name, source.object, target.parent, target.name, empty, owner) == -ESTALE && stored(f) == before,
			"empty target expectation is absence, not permission to replace a new object");
		target = select(p, "target", owner);
		okay(p.remove("target", owner, false), "remove expected destination"); before = stored(f);
		check(a.renameRetained(source.parent, source.name, source.object, target.parent, target.name, target.object, owner) == -ESTALE && stored(f) == before,
			"selected existing destination cannot silently become an absent destination");
		check(a.renameRetained(source.parent, source.name, source.object, target.parent, target.name, empty, owner) == 0 &&
			absent(f, "source") && nativeRead(f.root.fd(), "target") == "NEW", "matching explicit absence can receive a renamed source");
		target = select(p, "target", owner); before = stored(f);
		check(a.renameRetained(target.parent, target.name, target.object, target.parent, target.name, target.object, owner) == 0 && stored(f) == before,
			"same selected object rename remains a byte-preserving no-op");
		check(a.removeRetained(target.parent, target.name, empty, owner, false) == -EBADF &&
			a.linkRetained(target.parent, target.name, empty, context.root(), "bad", owner) == -EBADF &&
			a.renameRetained(target.parent, target.name, empty, context.root(), "bad", empty, owner) == -EBADF && stored(f) == before,
			"missing expected source never disables retained identity checks");
		Fixture other(base, "foreign-selection"); other.file("data", "FOREIGN"); FilesystemAuthority foreign;
		okay(other.admit(foreign, {}, configuration), "foreign authority"); RecordedReference foreignRoot, foreignData;
		okay(foreign.root(foreignRoot), "foreign root"); okay(foreign.lookup(foreignRoot, "data", owner, foreignData), "foreign data");
		check(a.removeRetained(target.parent, target.name, foreignData, owner, false) == -EBADF &&
			a.renameRetained(target.parent, target.name, target.object, context.root(), "bad", foreignData, owner) == -EBADF && stored(f) == before,
			"foreign expected identities cannot authorize mutation of this authority");
		foreignRoot.reset(); foreignData.reset(); okay(foreign.close(), "foreign close");
		check(a.state() == ComponentState::ActiveDevelopment, "managed selection mismatches preserve active state");
	}
	okay(a.close(), "stale close");
}

void refusalAndFailure(const std::string& base, ComponentVolume configuration) {
	auto owner = credentials(), super = credentials(0, 0);
	Fixture f(base, "refusals"); f.dir("sticky", metadata(Kind::Directory, 999, 201, 01777));
	f.file("sticky/victim", "VICTIM", metadata(Kind::Regular, 777, 201, 0644));
	f.file("source", "SOURCE"); f.dir("readonly-directory", metadata(Kind::Directory, 101, 201, 0555));
	f.dir("empty"); f.dir("gone");
	FilesystemAuthority a; okay(f.admit(a, {}, configuration), "refusal authority");
	{
		PathContext context; okay(PathContext::create(a, context), "refusal context"); PathResolver p(context);
		auto before = stored(f);
		check(p.remove("sticky/victim", owner, false) == -EPERM &&
			p.rename("sticky/victim", nullptr, "moved", nullptr, owner) == -EPERM &&
			p.rename("source", nullptr, "sticky/victim", nullptr, owner) == -EPERM && stored(f) == before,
			"sticky policy protects both source and replacement destination");
		check(p.rename("readonly-directory", nullptr, "changed", nullptr, owner) == -EACCES &&
			p.rename("empty", nullptr, "readonly-directory", nullptr, owner) == -EACCES && stored(f) == before,
			"new pathname rename checks documented source and replaced-directory write permission");
		auto gone = select(p, "gone", owner); PathContext orphan;
		okay(context.withCurrentDirectory(gone.object, owner, orphan), "orphan context"); PathResolver absentParent(orphan);
		okay(p.remove("gone", owner, true), "remove held empty directory"); before = stored(f); RecordedReference output;
		check(absentParent.create("child", owner, Kind::Regular, 0600, "", DataAccess::Read, output) == -ENOENT &&
			stored(f) == before && a.state() == ComponentState::ActiveDevelopment,
			"removed retained parent refuses creation before staging or poisoning");
		check(p.remove("sticky/victim", super, false) == 0, "guest administrator retains documented sticky override");
	}
	okay(a.close(), "refusal close");

	Fixture ro(base, "read-only"); ro.file("file", "READONLY"); ro.dir("directory");
	configuration.readOnly = true; FilesystemAuthority readonly; okay(ro.admit(readonly, {}, configuration), "read-only authority");
	{
		PathContext context; okay(PathContext::create(readonly, context), "read-only context"); PathResolver p(context);
		auto before = stored(ro); RecordedReference output;
		check(p.create("new", owner, Kind::Regular, 0600, "", DataAccess::Read, output) == -EROFS &&
			p.link("file", nullptr, "alias", nullptr, owner, follow) == -EROFS &&
			p.rename("file", nullptr, "renamed", nullptr, owner) == -EROFS && p.remove("file", owner, false) == -EROFS,
			"all namespace mutation consumers retain read-only enforcement");
		check(p.chmod("file", owner, 0600, follow) == -EROFS && p.chown("file", super, 303, std::nullopt, follow) == -EROFS &&
			p.truncate("file", owner, 1, follow) == -EROFS && stored(ro) == before && nativeRead(ro.root.fd(), "file") == "READONLY",
			"metadata and truncate consumers preserve read-only state and exact data");
	}
	okay(readonly.close(), "readonly close");

	configuration.readOnly = false;
	Fixture failed(base, "publication-failure"); failed.file("file", "DATA");
	auto fault = std::make_shared<OneFault>(); FilesystemAuthority poisoned;
	okay(failed.admit(poisoned, fault, configuration), "fault authority");
	{
		PathContext context; okay(PathContext::create(poisoned, context), "fault context"); PathResolver p(context);
		fault->arm(FaultPoint::RecordWrite);
		check(p.rename("file", nullptr, "moved", nullptr, owner) == -EIO && fault->hits == 1 &&
			poisoned.state() == ComponentState::Poisoned && !absent(failed, "moved"),
			"retained mutation shares real post-native publication failure withdrawal");
		RecordedStatus ignored;
		check(p.status("moved", owner, follow, ignored) == -EUCLEAN && p.remove("moved", owner, false) == -EUCLEAN,
			"uncertain commit withdraws reads and future mutations together");
	}
}
}

int main(int argc, char** argv) {
	alarm(60);
	if (argc != 2) return 2;
	try {
		pathNativePrerequisite(argv[1]);
		for (auto profile : {NativeHandleProfile::Export, NativeHandleProfile::IdentityOnly}) {
			auto configuration = volume(); configuration.handleProfile = profile;
			ordinary(argv[1], configuration); retainedParents(argv[1], configuration);
			staleSelections(argv[1], configuration); refusalAndFailure(argv[1], configuration);
		}
	} catch (const std::exception& error) {
		std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1;
	}
	return finish("filesystem_path_mutations");
}
