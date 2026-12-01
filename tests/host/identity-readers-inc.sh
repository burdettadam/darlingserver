#!/bin/sh
# Extract the actual authorization consumers and the existing pure policy rules.
set -eu
root=$1
out=$2
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
"$here/extract-static.sh" "$root/src/code-signing.cpp" \
    DarlingServer::CodeSigning::taskPortRule DarlingServer::CodeSigning::attachRule \
    DarlingServer::CodeSigning::applyPolicy > "$out"
"$here/extract-static.sh" "$root/src/call.cpp" \
    DarlingServer::Call::SetSystemConfig::processCall DarlingServer::Call::SetPlatformIdentity::processCall \
    lookUpCodeSigningTarget DarlingServer::Call::_mediateAttach >> "$out"
# The static hook lives one indentation level inside DTapeHooks; normalize only
# that indentation so the common extractor sees its complete function body.
sed 's/^\t//' "$root/src/server.cpp" |
    "$here/extract-static.sh" /dev/stdin dtape_hook_task_port_allowed >> "$out"
