#!/bin/sh
# Production scheduler/admission bodies; the selected old revision keeps its
# actual paired impersonate implementation for executable baseline controls.
set -eu
root=$1
out=$2
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
sh "$here/ordinary-lifetime-scheduler-inc.sh" "$root" "$out"
sh "$here/extract-static.sh" "$root/src/thread.cpp" \
	DarlingServer::Thread::waitUntilRunning DarlingServer::Thread::waitUntilNotRunning >> "$out"
sh "$here/extract-static.sh" "$root/src/server.cpp" \
	DarlingServer::Server::scheduleThread DarlingServer::Server::prepareThread >> "$out"
if grep -q '^int DarlingServer::Thread::withImpersonation(' "$root/src/thread.cpp"; then
	sh "$here/extract-static.sh" "$root/src/server.cpp" \
		DarlingServer::Server::prepareThreadWake DarlingServer::Server::postThreadWake >> "$out"
fi
