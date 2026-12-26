#!/bin/sh
# Extract the production admission and descriptor checks for both host builds.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$1
output=$2
sh "$here/extract-static.sh" "$root/src/process.cpp" \
    DarlingServer::Process::setTracerProcess \
    DarlingServer::Process::_selectedExecStartupStatusLocked \
    DarlingServer::Process::_selectedExecStandardObservationStatusLocked \
    DarlingServer::Process::_publicationAcceptedLocked \
    DarlingServer::Process::_execCompletionStatusLocked \
    DarlingServer::Process::_selectedExecStandardPlanStatusLocked > "$output"
printf '%s\n' 'namespace DarlingServer::Filesystem {' >> "$output"
sh "$here/extract-static.sh" "$root/src/process-filesystem.cpp" \
    ExecStandardDescriptors::observe ExecStandardDescriptors::sameObservation >> "$output"
printf '%s\n' '}' >> "$output"
