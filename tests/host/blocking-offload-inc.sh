#!/bin/sh
set -eu
root=$1
out=$2
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
sh "$here/microthread-inc.sh" "$root" "$out"
awk '
	/^struct DarlingServer::BlockingWork :/ { on = 1 }
	on { print }
	on && /^};/ { on = 0; found = 1 }
	END { exit found ? 0 : 1 }
' "$root/src/thread.cpp" >> "$out"
sh "$here/extract-static.sh" "$root/src/thread.cpp" blockingWorkQueue \
	DarlingServer::Thread::runBlocking DarlingServer::Thread::submitBlocking DarlingServer::Thread::_runBlocking \
	DarlingServer::Thread::snapshotBlockingWork DarlingServer::Thread::countBlockingWork \
	DarlingServer::Thread::requestBlockingWorkCancellation DarlingServer::Thread::resume >> "$out"
