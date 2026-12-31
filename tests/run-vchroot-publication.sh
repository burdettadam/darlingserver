#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
source_root=${2:-$root}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-vchroot-publication.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
sh "$root/tests/host/vchroot-inc.sh" "$root" "$work" "$source_root"
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -pthread \
    -I"$work/include" -I"$root/include" -I"$root/internal-include" \
    -DVCHROOT_PROCESS_INC=\""$work/process.inc"\" -DVCHROOT_CALL_INC=\""$work/call.inc"\" \
    -DVCHROOT_DESTRUCTOR_INC=\""$work/destructor.inc"\" \
    -DVCHROOT_UTILITY_SOURCE=\""$root/src/utility.cpp"\"
# The historical source control predates observed startup.
if [ "$source_root" = "$root" ]; then
    set -- "$@" -DDSERVER_OBSERVED_USER_COMMAND=1
fi
if [ "${VCHROOT_PUBLICATION_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
"$compiler" "$@" "$root/tests/host/vchroot_publication_test.cpp" -o "$work/test"
"$work/test" "$work"
