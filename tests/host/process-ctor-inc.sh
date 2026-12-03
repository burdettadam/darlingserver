#!/bin/sh
# Usage: process-ctor-inc.sh <source-root> <out.inc>
# Writes the ordinary constructor and its two-phase ownership path verbatim.
set -eu
awk '
	/^DarlingServer::Process::Process\(ID id/ { on = 1 }
	on { print }
	on && /^};?$/ { on = 0; found = 1 }
	END { exit found ? 0 : 1 }
' "$1/src/process.cpp" > "$2" || { echo "process-ctor-inc: constructor not found" >&2; exit 1; }
if grep -q '^DarlingServer::Process::PendingRegistration DarlingServer::Process::prepare(' "$1/src/process.cpp"; then
	awk '
		/^DarlingServer::Process::PendingRegistration DarlingServer::Process::prepare\(/ ||
		/^void DarlingServer::Process::PendingRegistration::/ ||
		/^DarlingServer::Process::PendingRegistration::~PendingRegistration\(/ ||
		/^DarlingServer::Process::PendingRegistration& DarlingServer::Process::PendingRegistration::operator=/ ||
		/^void DarlingServer::Process::_initialize\(/ ||
		/^void DarlingServer::Process::_dispose\(/ ||
		/^void DarlingServer::Process::_releasePrimaryResources\(/ { on = 1 }
		on { print }
		on && /^};?$/ { on = 0 }
	' "$1/src/process.cpp" >> "$2"
fi
