// Include the real source once so the empty-target language boundary can be
// tested directly. Linux symlinkat refuses an empty target; no native object
// or readlink result is fabricated to claim otherwise.
#include "../../src/filesystem-path-resolver.cpp"
#include "filesystem_path_support.hpp"
#include <csignal>

using namespace ComponentTest;

namespace {
ResolveOptions options(PathFinalSymlink link = PathFinalSymlink::Follow, MissingFinal missing = MissingFinal::Reject,
	CredentialBasis basis = CredentialBasis::Effective) { return {link, missing, basis}; }

std::string opened(PathResolver& resolver, FilesystemAuthority& authority, const std::string& path,
	const OperationCredentials& user, PathFinalSymlink links = PathFinalSymlink::Follow) {
	RecordedReference data;
	okay(resolver.open(path, user, DataAccess::Read, links, data), "regular resolved data open");
	return read(authority, data);
}

void language() {
	std::string output = "unchanged";
	check(substituteSymlink("", "link/tail", 4, output) == -ENOENT && output == "unchanged",
		"language-only empty symlink target returns ENOENT without output change");
	check(substituteSymlink(std::string("a\0b", 3), "link", 4, output) == -EINVAL && output == "unchanged",
		"language-only embedded NUL target cannot produce a different interpreted name");
	check(substituteSymlink("a", "link", 5, output) == -EINVAL && output == "unchanged",
		"language-only invalid suffix offset refuses");
	check(substituteSymlink("/", "link//tail", 4, output) == 0 && output == "///tail",
		"language substitution preserves root and slash semantics");
	check(substituteSymlink(std::string(PathResolver::maxPathBytes, '/'), "link", 4, output) == 0 &&
		output.size() == PathResolver::maxPathBytes, "language substitution permits exactly the component path budget");
	check(substituteSymlink(std::string(PathResolver::maxPathBytes, '/'), "link/tail", 4, output) == -ENAMETOOLONG &&
		output.size() == PathResolver::maxPathBytes, "language substitution checks target plus remaining suffix before publication");
}

void traversal(const std::string& base) {
	Fixture f(base, "traversal");
	f.dir("a"); f.dir("a/b"); f.dir("no-search", metadata(Kind::Directory, 101, 201, 0600));
	f.dir("Volumes"); f.dir("Volumes/SystemRoot");
	f.file("top", "TOP"); f.file("a/data", "PARENT"); f.file("a/b/data", "DATA");
	f.file("Case", "case-sensitive"); f.file("Volumes/SystemRoot/file", "recorded-name");
	f.file(std::string(255, 'n'), "maximum-name");
	f.symlink("rel", "a/b/data"); f.symlink("abs", "/a/b/data");
	f.symlink("dirlink", "a/b"); f.symlink("a/b/up", "../data"); f.symlink("a/b/root", "/top");
	f.symlink("slash", "/"); f.symlink("slashes", "////"); f.symlink("dangling", "absent");
	f.symlink("loop", "loop"); f.symlink("cycle-a", "cycle-b"); f.symlink("cycle-b", "cycle-a");
	f.symlink("native-looking", "/etc/passwd"); f.symlink("component-long", std::string(256, 'x'));
	f.symlink("expansion-long", std::string(4090, '/') + "a");
	for (unsigned index = 0; index < 40; ++index)
		f.symlink("chain-" + std::to_string(index), index == 39 ? "top" : "chain-" + std::to_string(index + 1));
	f.symlink("chain-41", "chain-0");
	FilesystemAuthority a; okay(f.admit(a), "traversal authority"); auto owner = credentials();
	{
		PathContext context; okay(PathContext::create(a, context), "traversal context"); PathResolver resolver(context);
		PathSelection selected; RecordedStatus value; RecordedReference data;
		check(opened(resolver, a, "a/./b/../data", owner) == "PARENT", "dot and dotdot are evaluated in traversal order");
		check(opened(resolver, a, "//a///b//data", owner) == "DATA", "slash runs retain the single managed-root interpretation");
		check(opened(resolver, a, "rel", owner) == "DATA" && opened(resolver, a, "abs", owner) == "DATA",
			"relative and absolute final links open actual selected data");
		check(opened(resolver, a, "a/b/up", owner) == "PARENT", "relative symlink is based at its containing directory");
		check(opened(resolver, a, "a/b/root", owner) == "TOP", "absolute symlink resets to retained managed root");
		check(opened(resolver, a, "slash/top", owner) == "TOP" && opened(resolver, a, "slashes/top", owner) == "TOP",
			"slash-only symlink targets preserve following components");
		check(opened(resolver, a, "dirlink/data", owner, PathFinalSymlink::Reject) == "DATA", "final no-follow still follows a prefix symlink");
		check(resolver.resolve("top/../a", owner, {}, selected) == -ENOTDIR, "dotdot cannot erase a nondirectory prefix");
		check(resolver.resolve("absent/../top", owner, {}, selected) == -ENOENT, "dotdot cannot erase a missing prefix");
		check(resolver.resolve("no-search/../top", owner, {}, selected) == -EACCES, "dotdot cannot erase a denied existing ancestor");
		check(resolver.resolve("case", owner, {}, selected) == -ENOENT, "exact-byte name policy does not infer case folding");
		check(opened(resolver, a, "/Volumes/SystemRoot/file", owner) == "recorded-name", "host-export spelling is an ordinary recorded name");
		check(resolver.resolve("native-looking", owner, {}, selected) == -ENOENT, "absolute links cannot select native host paths");
		check(resolver.resolve("/.nofollow/top", owner, {}, selected) == -ENOENT, "no compatibility prefix bypass is added");

		for (auto policy : {PathFinalSymlink::Follow, PathFinalSymlink::Retain, PathFinalSymlink::Reject}) {
			std::string tag = std::to_string(static_cast<int>(policy));
			okay(resolver.resolve("dirlink///", owner, options(policy), selected), "trailing directory link");
			check(status(a, selected.object).metadata.kind == Kind::Directory && selected.requiresDirectory,
				"trailing slash follows directory symlink for final policy " + tag);
			check(resolver.resolve("a/b/", owner, options(policy), selected) == 0,
				"trailing slash accepts a direct directory for final policy " + tag);
			check(resolver.resolve("top/", owner, options(policy), selected) == -ENOTDIR,
				"trailing slash refuses a regular file for final policy " + tag);
			check(resolver.resolve("rel/", owner, options(policy), selected) == -ENOTDIR,
				"trailing slash refuses link-to-file for final policy " + tag);
			check(resolver.resolve("dangling/", owner, options(policy), selected) == -ENOENT,
				"trailing slash refuses dangling link for final policy " + tag);
		}
		okay(resolver.status("rel", owner, PathFinalSymlink::Retain, value), "literal final link status");
		check(value.metadata.kind == Kind::Symlink, "retain policy selects the final symlink itself");
		check(resolver.resolve("rel", owner, options(PathFinalSymlink::Reject), selected) == -ELOOP,
			"reject policy reports ELOOP for a final symlink");
		check(resolver.open("rel", owner, DataAccess::Read, PathFinalSymlink::Retain, data) == -EOPNOTSUPP,
			"literal-link selection does not fabricate regular data access");
		std::string target;
		okay(resolver.readlink("rel", owner, target), "read selected link");
		check(target == "a/b/data", "readlink returns literal selected target contents");
		check(resolver.readlink("dirlink/", owner, target) == -EINVAL && target == "a/b/data",
			"readlink trailing slash selects a directory and preserves output on refusal");
		check(resolver.readlink("top", owner, target) == -EINVAL, "readlink of regular data refuses");
		check(resolver.resolve("loop", owner, {}, selected) == -ELOOP &&
			resolver.resolve("cycle-a", owner, {}, selected) == -ELOOP, "self and multi-object link loops terminate with ELOOP");
		check(opened(resolver, a, "chain-0", owner) == "TOP", "exactly forty symlink follows can select actual data");
		check(resolver.resolve("chain-41", owner, {}, selected) == -ELOOP, "forty-one symlink follows refuse");
		check(resolver.resolve("component-long", owner, {}, selected) == -ENAMETOOLONG, "expanded components obey the name bound");
		check(resolver.resolve("expansion-long/b/data", owner, {}, selected) == -ENAMETOOLONG,
			"native symlink target plus pending suffix obeys the expansion budget");
		check(opened(resolver, a, std::string(4093, '/') + "top", owner) == "TOP", "exactly 4096 input bytes are admitted by the development bound");
		check(resolver.resolve(std::string(4094, '/') + "top", owner, {}, selected) == -ENAMETOOLONG,
			"4097 input bytes refuse before traversal");
		check(opened(resolver, a, std::string(255, 'n'), owner) == "maximum-name", "255-byte native component selects data");
		check(resolver.resolve(std::string(256, 'n'), owner, {}, selected) == -ENAMETOOLONG, "256-byte component refuses without truncation");
		okay(resolver.resolve("top", owner, {}, selected), "saved output for input refusals");
		auto saved = status(a, selected.object).key;
		check(resolver.resolve("", owner, {}, selected) == -ENOENT && status(a, selected.object).key == saved,
			"empty pathname refuses without replacing selected output");
		check(resolver.resolve(std::string("top\0ignored", 11), owner, {}, selected) == -EINVAL && status(a, selected.object).key == saved,
			"embedded pathname NUL is rejected by the internal string interface");
		auto bad = options(); bad.finalSymlink = static_cast<PathFinalSymlink>(99);
		check(resolver.resolve("top", owner, bad, selected) == -EINVAL, "unknown final-link policy refuses");
		bad = options(); bad.missingFinal = static_cast<MissingFinal>(99);
		check(resolver.resolve("top", owner, bad, selected) == -EINVAL, "unknown missing-leaf policy refuses");
		bad = options(); bad.credentialBasis = static_cast<CredentialBasis>(99);
		check(resolver.resolve("top", owner, bad, selected) == -EINVAL, "unknown credential basis refuses");
		check(resolver.openSelected(selected, owner, static_cast<DataAccess>(99), data) == -EINVAL,
			"selected data open validates its access mode");
		check(a.searchRetainedDirectory(context.root(), owner, static_cast<CredentialBasis>(99)) == -EINVAL,
			"authority retained search also rejects an invalid basis");
		check(a.lookupRetained(context.root(), "..", owner, CredentialBasis::Effective, data) == -EINVAL,
			"named lookup cannot bypass the dedicated parent traversal helper");
		check(FilesystemAuthority::productionActivationStatus() == -EOPNOTSUPP, "path component does not activate production authority");
	}
	okay(a.close(), "traversal clean close");
}

void credentialsAndOperations(const std::string& base) {
	Fixture f(base, "credentials-and-operations");
	f.dir("real", metadata(Kind::Directory, 111, 211, 0700));
	f.dir("effective", metadata(Kind::Directory, 222, 222, 0700));
	f.dir("group", metadata(Kind::Directory, 999, 333, 0010));
	f.dir("no-write", metadata(Kind::Directory, 101, 201, 0555));
	f.dir("writable");
	f.file("real/data", "REAL", metadata(Kind::Regular, 111, 211, 0400));
	f.file("effective/data", "EFFECTIVE", metadata(Kind::Regular, 222, 222, 0400));
	f.file("group/data", "GROUP", metadata(Kind::Regular, 999, 333, 0040));
	f.file("precedence", "OWNER", metadata(Kind::Regular, 101, 201, 0004));
	f.file("old", "OLD"); f.file("replacement", "NEW"); f.file("mutable", "mutate");
	f.symlink("real-link", "real/data"); f.symlink("effective-link", "effective/data");
	f.symlink("missing-link", "writable/missing");
	FilesystemAuthority a; okay(f.admit(a), "operation authority"); auto owner = credentials(), super = credentials(0, 0);
	{
		PathContext context; okay(PathContext::create(a, context), "operation context"); PathResolver resolver(context);
		OperationCredentials split{111, 222, 211, 222, {}, 0022};
		RecordedReference data;
		check(resolver.access("real-link", split, R_OK) == 0, "access uses real credentials through symlink prefixes and final object");
		check(resolver.open("real-link", split, DataAccess::Read, PathFinalSymlink::Follow, data) == -EACCES,
			"data open uses effective credentials through the same link");
		check(opened(resolver, a, "effective-link", split) == "EFFECTIVE", "effective-only path opens actual data");
		check(resolver.access("effective-link", split, R_OK) == -EACCES, "real-ID access cannot borrow an effective search grant");
		auto member = owner; member.supplementaryGroups.push_back(333);
		check(opened(resolver, a, "group/data", member) == "GROUP" && resolver.access("group/data", member, R_OK) == 0,
			"supplementary group grants apply at prefix and final selection");
		check(resolver.access("group/data", owner, R_OK) == -EACCES, "group permission is rechecked for each credential snapshot");
		check(resolver.access("precedence", owner, R_OK) == -EACCES, "owner class does not fall through to permissive other bits");
		check(resolver.access("precedence", credentials(404, 405), R_OK) == 0, "other class works for a different user");
		check(resolver.access("old", owner, 8) == -EINVAL, "unknown access mask refuses");
		for (unsigned field = 0; field < 6; ++field) {
			auto invalid = owner;
			if (field == 0) invalid.realUid = UINT32_MAX;
			if (field == 1) invalid.effectiveUid = UINT32_MAX;
			if (field == 2) invalid.realGid = UINT32_MAX;
			if (field == 3) invalid.effectiveGid = UINT32_MAX;
			if (field == 4) invalid.supplementaryGroups = {UINT32_MAX};
			if (field == 5) invalid.supplementaryGroups.resize(257, 333);
			PathSelection selected;
			check(resolver.resolve("/", invalid, {}, selected) == -EINVAL,
				"credential input validation covers field " + std::to_string(field));
		}

		PathSelection selected; okay(resolver.resolve("old", owner, {}, selected), "select object before managed replacement");
		RecordedReference oldData; okay(resolver.openSelected(selected, owner, DataAccess::ReadWrite, oldData), "open selected original data");
		auto originalKey = status(a, selected.object).key;
		okay(a.rename(context.root(), "replacement", context.root(), "old", owner), "managed replacement between selection and open");
		data = oldData;
		check(resolver.openSelected(selected, owner, DataAccess::Read, data) == -ESTALE && status(a, data).key == originalKey,
			"openSelected refuses a changed leaf and leaves the output reference alone");
		check(status(a, selected.object).key == originalKey && status(a, selected.object).logicalLinks == 0,
			"resolution retains the original identity after managed replacement");
		check(read(a, oldData) == "OLD" && opened(resolver, a, "old", owner) == "NEW",
			"old admitted data and new named data remain distinct native objects");
		okay(a.write(oldData, owner, 0, bytes("PIN")), "write retained replaced data");
		check(read(a, oldData) == "PIN" && nativeRead(f.root.fd(), "old") == "NEW",
			"retained data writes cannot retarget the replacement name");
		check(a.state() == ComponentState::ActiveDevelopment, "ordinary managed replacement refusal does not poison authority");

		okay(resolver.resolve("mutable", owner, {}, selected), "select before permission change");
		okay(a.chmod(selected.object, owner, 0000), "revoke selected permissions");
		check(resolver.openSelected(selected, owner, DataAccess::Read, data) == -EACCES,
			"openSelected rechecks final permissions instead of using selection as a grant");
		check(a.accessRetained(selected.object, owner, R_OK) == -EACCES, "retained access rechecks final permissions");
		okay(a.chmod(selected.object, owner, 0600), "restore selected permissions");
		okay(resolver.open("mutable", owner, DataAccess::ReadWrite, PathFinalSymlink::Follow, data), "resolved writable data");
		auto revision = status(a, data).metadata.contentRevision;
		okay(a.write(data, owner, 0, bytes("EDIT")), "data write after resolution");
		okay(a.truncate(data, owner, 4), "data truncate after resolution");
		check(read(a, data) == "EDIT" && nativeRead(f.root.fd(), "mutable") == "EDIT" &&
			status(a, data).metadata.contentRevision == revision + 2, "resolved data writes and truncate use actual native data and revision accounting");

		okay(resolver.resolve("writable/new", owner, options(PathFinalSymlink::Follow, MissingFinal::Allow), selected), "select missing final for create");
		check(!selected.object && selected.hasNamedLeaf() && selected.name == "new" && !selected.requiresDirectory,
			"missing-final selection returns a retained parent and exact leaf");
		okay(a.create(selected.parent, selected.name, owner, Kind::Regular, 0666, "", DataAccess::ReadWrite, data), "create at resolved parent");
		okay(a.write(data, owner, 0, bytes("CREATED")), "write newly created data");
		check(opened(resolver, a, "writable/new", owner) == "CREATED" && nativeRead(f.root.fd(), "writable/new") == "CREATED",
			"general missing-leaf selection composes with actual authority creation and data operations");
		check(resolver.resolve("missing/child", owner, options(PathFinalSymlink::Follow, MissingFinal::Allow), selected) == -ENOENT,
			"missing-final allowance never skips a missing ancestor");
		check(resolver.resolve("writable/missing/.", owner, options(PathFinalSymlink::Follow, MissingFinal::Allow), selected) == -ENOENT,
			"missing-final allowance does not erase an explicit trailing dot");
		okay(resolver.resolve("missing-link", owner, options(PathFinalSymlink::Follow, MissingFinal::Allow), selected), "select dangling link target");
		check(!selected.object && selected.name == "missing", "follow policy selects a missing link target rather than the link name");
		okay(resolver.resolve("missing-link", owner, options(PathFinalSymlink::Retain, MissingFinal::Allow), selected), "retain dangling link");
		check(status(a, selected.object).metadata.kind == Kind::Symlink, "retain policy preserves an existing dangling final link");
		check(resolver.resolve("writable/new-directory/", owner, options(PathFinalSymlink::Follow, MissingFinal::Allow), selected) == -ENOENT,
			"ordinary missing-final allowance cannot create a nondirectory through trailing slash");
		okay(resolver.resolve("writable/new-directory/", owner, options(PathFinalSymlink::Follow, MissingFinal::AllowDirectory), selected), "select missing directory");
		check(!selected.object && selected.requiresDirectory, "directory-creation selection preserves trailing slash requirement");
		okay(a.create(selected.parent, selected.name, owner, Kind::Directory, 0755, "", DataAccess::Read, data), "create selected directory");
		check(status(a, data).metadata.kind == Kind::Directory && S_ISDIR(nativeStat(f.root.fd(), "writable/new-directory").st_mode),
			"directory selection composes with an actual native directory create");
		okay(resolver.resolve("no-write/new", owner, options(PathFinalSymlink::Follow, MissingFinal::Allow), selected), "select in unwritable directory");
		check(a.create(selected.parent, selected.name, owner, Kind::Regular, 0600, "", DataAccess::Read, data) == -EACCES,
			"missing-final selection does not grant parent write permission");
		check(faccessat(f.root.fd(), "no-write/new", F_OK, 0) < 0 && errno == ENOENT,
			"refused creation leaves the native namespace unchanged");

		Fixture foreignFixture(base, "foreign-open"); foreignFixture.file("data", "FOREIGN");
		FilesystemAuthority foreignAuthority; okay(foreignFixture.admit(foreignAuthority), "foreign open authority");
		RecordedReference foreignRoot, foreignData;
		okay(foreignAuthority.root(foreignRoot), "foreign open root");
		okay(foreignAuthority.lookup(foreignRoot, "data", owner, foreignData), "foreign selected object");
		check(a.accessRetained(foreignData, owner, R_OK) == -EBADF, "retained access rejects a foreign object");
		check(a.openRetained(context.root(), "old", foreignData, owner, DataAccess::Read, data) == -EBADF,
			"selected open rejects an expected object from another authority");
		foreignRoot.reset(); foreignData.reset(); okay(foreignAuthority.close(), "foreign open clean close");
		(void)super;
	}
	okay(a.close(), "operation clean close");
}

void disposition(const std::string& base) {
	{
		Fixture f(base, "readonly-path"); f.file("data", "READONLY"); FilesystemAuthority a;
		okay(f.admit(a, {}, volume(true)), "readonly path authority");
		{
			PathContext context; okay(PathContext::create(a, context), "readonly context"); PathResolver resolver(context);
			auto owner = credentials(); PathSelection selected; RecordedReference data;
			check(opened(resolver, a, "data", owner) == "READONLY", "readonly volume still permits resolved data reads");
			check(resolver.access("data", owner, W_OK) == -EROFS, "resolved access preserves readonly refusal");
			check(resolver.open("data", owner, DataAccess::Write, PathFinalSymlink::Follow, data) == -EROFS,
				"resolved writable open preserves readonly refusal");
			okay(resolver.resolve("new", owner, options(PathFinalSymlink::Follow, MissingFinal::Allow), selected), "readonly missing selection");
			check(a.create(selected.parent, selected.name, owner, Kind::Regular, 0600, "", DataAccess::Read, data) == -EROFS,
				"readonly missing selection is not mutation authorization");
		}
		okay(a.close(), "readonly path close");
	}
	{
		Fixture f(base, "poison-path"); f.file("data", "BEFORE"); auto fault = std::make_shared<OneFault>();
		FilesystemAuthority a; okay(f.admit(a, fault), "poison path authority");
		PathContext context; okay(PathContext::create(a, context), "poison context"); PathResolver resolver(context);
		auto owner = credentials(); RecordedReference data; PathSelection selected;
		okay(resolver.open("data", owner, DataAccess::ReadWrite, PathFinalSymlink::Follow, data), "open before poison");
		fault->arm(FaultPoint::BeforeNativeMutation);
		check(a.write(data, owner, 0, bytes("AFTER")) == -EIO, "recorded mutation fault remains a real authority refusal");
		check(resolver.resolve("/", owner, {}, selected) == -EUCLEAN, "slash-only resolution cannot use poisoned authority");
		check(resolver.resolve("data", owner, {}, selected) == -EUCLEAN, "named resolution cannot use poisoned authority");
		check(a.searchRetainedDirectory(context.root(), owner, CredentialBasis::Effective) == -EUCLEAN,
			"retained directory helper preserves withdrawal");
		check(resolver.access("data", owner, R_OK) == -EUCLEAN &&
			resolver.open("data", owner, DataAccess::Read, PathFinalSymlink::Follow, data) == -EUCLEAN,
			"path consumers preserve poisoned read refusal");
	}
}
}
int main(int argc, char** argv) {
	alarm(60);
	if (argc != 2) return 2;
	try { pathNativePrerequisite(argv[1]); language(); traversal(argv[1]); credentialsAndOperations(argv[1]); disposition(argv[1]); }
	catch (const std::exception& error) { std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1; }
	return finish("filesystem_path_resolver");
}
