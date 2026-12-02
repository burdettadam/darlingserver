#!/bin/sh
# Compile the actual internal component and exercise real native descriptors.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "${1:-$here/..}" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-filesystem-object.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
compiler=${CXX:-c++}
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -I"$root/internal-include"
if [ "${FILESYSTEM_OBJECT_SANITIZE:-0}" = 1 ]; then
	set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
fi
"$compiler" "$@" "$here/host/filesystem_object_test.cpp" \
	"$root/src/filesystem-object.cpp" "$root/src/utility.cpp" -o "$work/test"
mkdir "$work/fixture"
"$work/test" "$work/fixture"
