#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
source_root=${2:-$root}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-monitor-registration.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
source="$source_root/src/server.cpp"
if grep -q '^static void reserveMonitorSlot(' "$source"; then
    sh "$root/tests/host/extract-static.sh" "$source" reserveMonitorSlot > "$work/monitor.inc"
else
    : > "$work/monitor.inc"
fi
sh "$root/tests/host/extract-static.sh" "$source" \
    DarlingServer::Server::addMonitor DarlingServer::Server::removeMonitor >> "$work/monitor.inc"
sh "$root/tests/host/extract-static.sh" "$source" \
    DarlingServer::Server::retireMonitor >> "$work/monitor.inc"
# The actual constructor has a multiline initializer and an empty body.
# Keep its preexisting initializer-order/enum warnings outside the strict
# diagnostics for the registry methods under test.
printf '%s\n' '#pragma GCC diagnostic push' \
    '#pragma GCC diagnostic ignored "-Wreorder"' \
    '#pragma GCC diagnostic ignored "-Wextra"' >> "$work/monitor.inc"
awk '
    /^DarlingServer::Monitor::Monitor\(/ { active = 1 }
    active { print }
    active && /^[ \t]*[{][}];$/ { complete = 1; exit }
    END { exit complete ? 0 : 1 }
' "$source" >> "$work/monitor.inc"
printf '%s\n' '#pragma GCC diagnostic pop' >> "$work/monitor.inc"
sh "$root/tests/host/extract-static.sh" "$source" \
    DarlingServer::Monitor::enable DarlingServer::Monitor::disable \
    DarlingServer::Monitor::fd >> "$work/monitor.inc"
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -Wno-reorder -pthread \
    -I"$root/internal-include" -DMONITOR_REGISTRATION_INC=\""$work/monitor.inc"\"
if [ "${MONITOR_REGISTRATION_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
"$compiler" "$@" "$root/tests/host/monitor_registration_test.cpp" \
    "$root/src/utility.cpp" -o "$work/test"
"$work/test"
