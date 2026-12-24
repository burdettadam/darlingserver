#!/bin/sh
# New internal component only: ordinary native operations, no mounts/elevation.
# No startup registration, guest qualification or identity stand-in fallback.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "${1:-$here/..}" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-filesystem-authority.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
compiler=${CXX:-c++}
case "$compiler" in
	/*) ;;
	*/*) compiler="$PWD/$compiler" ;;
esac
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -I"$root/internal-include" -I"$root/include" -pthread
if [ "${FILESYSTEM_AUTHORITY_SANITIZE:-0}" = 1 ]; then
	set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
fi
# Build common dependencies once. The account control includes the authority body itself.
cd "$work"
"$compiler" "$@" -c "$root/src/readable-object.cpp" "$root/src/filesystem-object.cpp" \
	"$root/src/filesystem-records.cpp" "$root/src/utility.cpp"
"$compiler" "$@" "$here/host/filesystem_account_test.cpp" ./*.o -lcrypto -lmount -o ./account
"$compiler" "$@" -c "$root/src/filesystem-authority.cpp" "$root/src/filesystem-path-context.cpp"
sh "$here/run-filesystem-records.sh" all "$root"
./account
"$compiler" "$@" -c "$root/src/filesystem-path-resolver.cpp"
for test in authority path_bound path_resolver path_context path_mutation mount; do
	# The resolver boundary test includes the source directly.
	resolver=filesystem-path-resolver.o
	if [ "$test" = path_resolver ]; then resolver=; fi
	"$compiler" "$@" "$here/host/filesystem_${test}_test.cpp" filesystem-authority.o \
		filesystem-path-context.o ${resolver:+"$resolver"} filesystem-object.o filesystem-records.o \
		readable-object.o utility.o -lcrypto -lmount -o "./$test"
	mkdir "$test-fixture"
	"./$test" "$work/$test-fixture"
done
