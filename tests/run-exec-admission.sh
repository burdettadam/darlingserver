#!/bin/sh
# Bounded admission policy, actual Process phase gates and native channel owners.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "${1:-$here/..}" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-exec-admission.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
sh "$here/host/extract-static.sh" "$root/src/process.cpp" \
    DarlingServer::Process::setTracerProcess \
    DarlingServer::Process::_selectedExecStartupStatusLocked \
    DarlingServer::Process::_selectedExecStandardObservationStatusLocked \
    DarlingServer::Process::_publicationAcceptedLocked \
    DarlingServer::Process::_execCompletionStatusLocked \
    DarlingServer::Process::_selectedExecStandardPlanStatusLocked > "$work/process.inc"
printf '%s\n' 'namespace DarlingServer::Filesystem {' >> "$work/process.inc"
sh "$here/host/extract-static.sh" "$root/src/process-filesystem.cpp" \
    ExecStandardDescriptors::observe ExecStandardDescriptors::sameObservation >> "$work/process.inc"
printf '%s\n' '}' >> "$work/process.inc"
"${CXX:-c++}" -std=c++17 -g -O1 -Wall -Wextra -Werror -Wno-attributes -Wno-unused-private-field -pthread \
    -I"$root/internal-include" -I"$root/include" -I"$root/duct-tape/include" \
    -DEXEC_ADMISSION_PROCESS_GATE=\""$work/process.inc"\" \
    "$here/host/exec_admission_test.cpp" "$root/src/retained-image-memory.cpp" \
    "$root/src/utility.cpp" -o "$work/test"
"$work/test"
