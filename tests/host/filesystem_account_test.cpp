// Include the actual production body to test internal accounting independent
// of kernel handle order. Keys below are explicitly codec/accounting stand-ins.
// A caller may point this seam at the archived unpublished draft source.
#ifndef FILESYSTEM_AUTHORITY_SOURCE
#define FILESYSTEM_AUTHORITY_SOURCE "../../src/filesystem-authority.cpp"
#endif
#if defined(__GNUC__) && !defined(__clang__)
// Including a whole translation unit exposes its private implementation types
// to GCC's header-only linkage warning. This seam deliberately includes that
// same unit; ordinary component builds below keep all diagnostics enabled.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsubobject-linkage"
#pragma GCC diagnostic ignored "-Wunused-function"
#endif
#include FILESYSTEM_AUTHORITY_SOURCE
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif
#include "filesystem_authority_support.hpp"
using namespace ComponentTest;
int main() {
	auto config = volume();
	auto key = [&](uint8_t value) { return Key{config.volume, config.generation, 1, {value}}; };
	Snapshot value; value.volume = config.volume; value.generation = config.generation;
	value.root = key(3); value.sequence = 1; value.clean = true;
	value.records = {{key(1), metadata(Kind::Directory), 0}, {key(2), metadata(Kind::Directory), 0},
		{key(3), metadata(Kind::Directory), 0}};
	value.edges = {{key(3), "child", key(1)}, {key(1), "grandchild", key(2)}};
	DarlingServer::Filesystem::account(value);
	check(value.records[0].logicalLinks == 3 && value.records[1].logicalLinks == 2 && value.records[2].logicalLinks == 3,
		"nested directory accounting survives opaque-key order opposite to topology");
	check(validate(value) == 0, "actual accounting body agrees with independent graph validation");
	return finish("filesystem account production-body control");
}
