#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
source_root=${2:-$root}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-monitor-registration.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
sh "$root/tests/host/monitor-registration-inc.sh" "$source_root" "$work/monitor.inc"
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -Wno-reorder -pthread \
    -I"$root/internal-include" -DMONITOR_REGISTRATION_INC=\""$work/monitor.inc"\"
if [ "${MONITOR_REGISTRATION_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
"$compiler" "$@" "$root/tests/host/monitor_registration_test.cpp" \
    "$root/src/utility.cpp" -o "$work/test"
"$work/test"
