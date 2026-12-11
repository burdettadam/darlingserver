#!/bin/sh
# Compile the production completion/cancellation bodies in the filesystem fixture.
set -eu
root=$1
output=$2
source=${PROCESS_FILESYSTEM_EXEC_SOURCE:-$root/src/process.cpp}
: > "$output"
sh "$root/tests/host/extract-static.sh" "$root/src/process.cpp" \
    DarlingServer::Process::_nativeWorkStatus >> "$output"
for method in completeExecReplacement cancelExecCheckout noteExecFailed; do
    sh "$root/tests/host/extract-static.sh" "$source" \
        "DarlingServer::Process::$method" >> "$output"
done
