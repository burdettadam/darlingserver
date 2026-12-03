#ifndef FILESYSTEM_PATH_LEGACY_CONTRACT
#include <darlingserver/filesystem-object.hpp>
#include <darlingserver/filesystem-path-resolver.hpp>
#include <type_traits>
#endif
#include "filesystem_path_support.hpp"
#include <csignal>

using namespace ComponentTest;

#ifndef FILESYSTEM_PATH_LEGACY_CONTRACT
static_assert(!std::is_same<FinalSymlink, PathFinalSymlink>::value,
	"native mount lookup and recorded pathname policies are distinct types");
static_assert(FinalSymlink::Follow != FinalSymlink::NoFollow,
	"the existing native policy retains both public members");
static_assert(PathFinalSymlink::Follow != PathFinalSymlink::Retain &&
	PathFinalSymlink::Follow != PathFinalSymlink::Reject && PathFinalSymlink::Retain != PathFinalSymlink::Reject,
	"the recorded pathname policy retains its three distinct choices");
#endif

namespace {
void retainedContract(const std::string& base) {
	Fixture f(base, "retained-contract"); f.dir("parent"); f.dir("parent/cwd"); f.file("parent/cwd/data", "PINNED");
	FilesystemAuthority a; okay(f.admit(a), "retained contract authority"); auto owner = credentials();
	{
		RecordedReference root, parent, cwd, data;
		okay(a.root(root), "contract root"); okay(a.lookup(root, "parent", owner, parent), "contract parent");
		okay(a.lookup(parent, "cwd", owner, cwd), "contract cwd");
		int initial = a.open(cwd, "data", owner, DataAccess::Read, data);
		check(initial == 0 && read(a, data) == "PINNED", "contract control: initial legacy open reads the actual object");
#ifndef FILESYSTEM_PATH_LEGACY_CONTRACT
		PathContext context, relative; okay(PathContext::create(a, context), "contract context");
		okay(context.withCurrentDirectory(cwd, owner, relative), "contract retained cwd"); PathResolver resolver(relative);
#endif
		okay(a.chmod(parent, owner, 0000), "contract ancestor permission change");
		check(a.open(cwd, "data", owner, DataAccess::Read, data) == -EACCES,
			"contract control: published legacy ancestor refusal remains unchanged");
#ifdef FILESYSTEM_PATH_LEGACY_CONTRACT
		int opened = a.open(cwd, "data", owner, DataAccess::Read, data);
		int accessed = a.access(cwd, "data", owner, R_OK);
#else
		int opened = resolver.open("data", owner, DataAccess::Read, PathFinalSymlink::Follow, data);
		int accessed = resolver.access("data", owner, R_OK);
#endif
		std::printf("RETAINED_CONTRACT: open=%d access=%d\n", opened, accessed);
		check(opened == 0 && read(a, data) == "PINNED", "new retained contract: untraversed ancestor cannot veto relative data open");
		check(accessed == 0, "new retained contract: untraversed ancestor cannot veto relative real-ID access");
		okay(a.chmod(parent, owner, 0755), "contract restore ancestor");
	}
	okay(a.close(), "contract clean close");
}
#ifndef FILESYSTEM_PATH_LEGACY_CONTRACT
std::string opened(PathResolver& resolver, FilesystemAuthority& authority, const std::string& path,
	const OperationCredentials& user, const RecordedReference* dirfd = nullptr) {
	RecordedReference data;
	okay(resolver.open(path, user, DataAccess::Read, PathFinalSymlink::Follow, data, dirfd), "open path data");
	return read(authority, data);
}
void context(const std::string& base) {
	Fixture f(base, "context");
	f.dir("old"); f.dir("old/cwd"); f.dir("dest"); f.dir("gone");
	f.file("top", "root-data"); f.file("old/cwd/data", "cwd-data");
	f.file("dest/data", "dirfd-data"); f.file("dest/marker", "new-parent");
	FilesystemAuthority a; okay(f.admit(a), "context authority");
	auto owner = credentials(), super = credentials(0, 0);
	{
		PathContext rootContext; okay(PathContext::create(a, rootContext), "root context");
		check(status(a, rootContext.root()).key == status(a, rootContext.currentDirectory()).key, "new context retains the managed root as cwd");
		RecordedReference old, cwd, dest, file, gone;
		okay(a.lookup(rootContext.root(), "old", owner, old), "old parent");
		okay(a.lookup(old, "cwd", owner, cwd), "initial cwd");
		okay(a.lookup(rootContext.root(), "dest", owner, dest), "destination parent");
		okay(a.lookup(rootContext.root(), "top", owner, file), "regular reference");
		okay(a.lookup(rootContext.root(), "gone", owner, gone), "removable cwd");
		PathContext relative; okay(rootContext.withCurrentDirectory(cwd, owner, relative), "change cwd snapshot");
		check(status(a, relative.currentDirectory()).key == status(a, cwd).key &&
			status(a, relative.root()).key == status(a, rootContext.root()).key, "cwd update preserves the selected root");
		check(status(a, rootContext.currentDirectory()).key == status(a, rootContext.root()).key, "copied context update leaves earlier context unchanged");
		check(rootContext.withCurrentDirectory(file, owner, relative) == -ENOTDIR &&
			status(a, relative.currentDirectory()).key == status(a, cwd).key, "regular cwd refuses without replacing output");
		FilesystemAuthority absent;
		check(PathContext::create(absent, relative) == -EBADF &&
			status(a, relative.currentDirectory()).key == status(a, cwd).key, "invalid authority cannot replace a context");
		auto invalid = owner; invalid.umask = 01000;
		check(rootContext.withCurrentDirectory(cwd, invalid, relative) == -EINVAL, "cwd update validates current credentials");
		okay(a.chmod(cwd, owner, 0000), "deny cwd search");
		check(rootContext.withCurrentDirectory(cwd, owner, relative) == -EACCES, "cwd update requires effective search permission");
		okay(a.chmod(cwd, owner, 0755), "restore cwd search");
		PathResolver resolver(relative), absolute(rootContext);
		check(opened(resolver, a, "data", owner) == "cwd-data", "relative data open uses retained cwd");
		check(opened(resolver, a, "data", owner, &dest) == "dirfd-data", "explicit dirfd replaces cwd for a relative path");
		RecordedReference invalidFd;
		check(opened(resolver, a, "/top", owner, &invalidFd) == "root-data", "absolute pathname ignores an invalid dirfd");
		check(opened(resolver, a, "/top", owner, &file) == "root-data", "absolute pathname ignores a regular dirfd");
		PathSelection selection;
		check(resolver.resolve("data", owner, {}, selection, &invalidFd) == -EBADF, "relative pathname rejects an invalid dirfd");
		check(resolver.resolve("..", owner, {}, selection, &file) == -ENOTDIR, "dotdot cannot normalize away a regular dirfd");

		Fixture other(base, "foreign-context"); other.file("top", "foreign");
		FilesystemAuthority b; okay(other.admit(b), "foreign authority");
		RecordedReference foreign; okay(b.root(foreign), "foreign root");
		check(rootContext.withCurrentDirectory(foreign, owner, relative) == -EBADF, "context rejects a reference from another authority");
		check(resolver.resolve("top", owner, {}, selection, &foreign) == -EBADF, "relative resolver rejects a foreign dirfd");
		check(opened(resolver, a, "/top", owner, &foreign) == "root-data", "absolute resolver does not inspect an unused foreign dirfd");
		check(a.parentRetainedDirectory(foreign, owner, CredentialBasis::Effective, selection.object) == -EBADF,
			"current-parent helper rejects a foreign reference");
		foreign.reset(); okay(b.close(), "foreign orderly close");

		okay(a.rename(old, "cwd", dest, "moved", super), "move retained cwd");
		check(opened(resolver, a, "data", owner) == "cwd-data", "rename does not retarget a retained cwd");
		check(opened(resolver, a, "../marker", owner) == "new-parent", "cwd dotdot uses its current recorded and native parent after rename");
		check(opened(absolute, a, "../marker", owner, &cwd) == "new-parent", "dirfd dotdot uses the changed parent after rename");
		check(absolute.resolve("/old/cwd/data", owner, {}, selection) == -ENOENT, "removed old lexical cwd name is not reused");
		okay(absolute.resolve("/../../..", owner, {}, selection), "root dotdot clamp");
		check(status(a, selection.object).key == status(a, rootContext.root()).key, "repeated root dotdot stays at the managed root");

		okay(a.chmod(dest, owner, 0000), "deny untraversed ancestor");
		check(opened(resolver, a, "data", owner) == "cwd-data", "retained cwd open does not recheck an untraversed ancestor");
		check(opened(absolute, a, "data", owner, &cwd) == "cwd-data", "retained dirfd open does not recheck an untraversed ancestor");
		check(resolver.access("data", owner, R_OK) == 0, "relative real-ID access ignores an untraversed ancestor");
		RecordedReference openedOld;
		check(a.open(cwd, "data", owner, DataAccess::Read, openedOld) == -EACCES,
			"legacy component open retains its explicitly conservative ancestor policy");
		check(a.access(cwd, "data", owner, R_OK) == -EACCES,
			"legacy component access retains its conservative ancestor policy");
		check(absolute.resolve("/dest/moved/data", owner, {}, selection) == -EACCES,
			"absolute traversal still searches every existing prefix directory");
		check(resolver.resolve("../marker", owner, {}, selection) == -EACCES,
			"dotdot followed by a name searches the newly selected parent");
		okay(resolver.resolve("..", owner, {}, selection), "select denied parent itself");
		check(status(a, selection.object).key == status(a, dest).key, "selecting final dotdot does not search inside its target directory");
		okay(a.chmod(cwd, owner, 0000), "revoke retained cwd search");
		check(resolver.resolve("data", owner, {}, selection) == -EACCES, "retained cwd has no cached search grant");
		check(resolver.resolve(".", owner, {}, selection) == -EACCES, "dot still requires current directory search");
		check(resolver.resolve("..", owner, {}, selection) == -EACCES, "dotdot still requires source directory search");
		okay(a.chmod(cwd, owner, 0755), "restore retained cwd");
		okay(a.chmod(dest, owner, 0755), "restore ancestor");

		PathContext orphan; okay(rootContext.withCurrentDirectory(gone, owner, orphan), "orphan context before removal");
		PathResolver orphanResolver(orphan);
		okay(a.remove(rootContext.root(), "gone", super, true), "remove empty retained cwd");
		okay(orphanResolver.resolve(".", owner, {}, selection), "removed retained dot");
		check(status(a, selection.object).key == status(a, gone).key && status(a, gone).logicalLinks == 0,
			"removed retained dot still selects the same zero-link directory");
		check(orphanResolver.resolve("absent", owner, {}, selection) == -ENOENT, "removed retained directory does not invent child names");
		check(orphanResolver.resolve("..", owner, {}, selection) == -EOPNOTSUPP,
			"removed directory parent is explicitly unsupported rather than silently root");
		check(a.state() == ComponentState::ActiveDevelopment, "unsupported orphan traversal does not poison the authority");
		okay(a.chmod(rootContext.root(), super, 0000), "deny root search");
		okay(absolute.resolve("/", owner, {}, selection), "select root without a prefix");
		check(status(a, selection.object).key == status(a, rootContext.root()).key, "slash-only resolution does not add a root search requirement");
		check(absolute.resolve("/.", owner, {}, selection) == -EACCES, "explicit root dot searches root");
		check(absolute.resolve("/..", owner, {}, selection) == -EACCES, "root clamping does not bypass explicit dotdot search");
		check(absolute.resolve("/", invalid, {}, selection) == -EINVAL, "slash-only resolution still validates credentials");
		okay(a.chmod(rootContext.root(), super, 0777), "restore root");
		check(a.close() == -EBUSY, "context and selection ownership prevents premature orderly close");
	}
	check(a.close() == 0 && a.closeStatus() == CloseStatus::Confirmed, "released contexts permit verified orderly close");
}
#endif
}
int main(int argc, char** argv) {
	alarm(60);
	if (argc != 2) return 2;
	try {
		pathNativePrerequisite(argv[1]); retainedContract(argv[1]);
#ifndef FILESYSTEM_PATH_LEGACY_CONTRACT
		context(argv[1]);
#endif
	}
	catch (const std::exception& error) { std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1; }
	return finish("filesystem_path_context");
}
