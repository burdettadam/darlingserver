#!/bin/sh
# Contract controls over actual caller-owned native objects, without activation.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "${1:-$here/..}" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-path-mutations.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
compiler=${CXX:-c++}
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -I"$root/internal-include" -I"$root/include" -pthread
if [ "${FILESYSTEM_PATH_MUTATIONS_SANITIZE:-0}" = 1 ]; then
	set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
fi
"$compiler" "$@" "$here/host/filesystem_path_mutation_test.cpp" \
	"$root/src/filesystem-path-resolver.cpp" "$root/src/filesystem-path-context.cpp" \
	"$root/src/filesystem-authority.cpp" "$root/src/readable-object.cpp" "$root/src/filesystem-object.cpp" "$root/src/filesystem-records.cpp" "$root/src/utility.cpp" \
	-lcrypto -o "$work/mutations"
mkdir "$work/fixture"
"$work/mutations" "$work/fixture"
