#!/bin/sh
# Extract the production admission and descriptor checks for both host builds.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$1
output=$2
# setTracerProcess also registers the tracee. Include its shared state, not
# the unrelated status reporting and reaping methods that follow it.
awk '
    /^struct TraceeStatus [{]$/ { state = 1 }
    state { print }
    state && /^static std::unordered_map<.*> traceeStatuses;$/ { found = 1; exit }
    END { exit found ? 0 : 1 }
' "$root/src/process.cpp" > "$output"
sh "$here/extract-static.sh" "$root/src/process.cpp" \
    DarlingServer::Process::setTracerProcess \
    DarlingServer::Process::_selectedExecStartupStatusLocked \
    DarlingServer::Process::_selectedExecStandardObservationStatusLocked \
    DarlingServer::Process::_publicationAcceptedLocked \
    DarlingServer::Process::_execPreparationStatusLocked \
    DarlingServer::Process::_execCompletionStatusLocked \
    DarlingServer::Process::_selectedExecStandardPlanStatusLocked >> "$output"
printf '%s\n' 'namespace DarlingServer::Filesystem {' >> "$output"
sh "$here/extract-static.sh" "$root/src/process-filesystem.cpp" \
    ExecStandardDescriptors::observe ExecStandardDescriptors::sameObservation >> "$output"
printf '%s\n' '}' >> "$output"
