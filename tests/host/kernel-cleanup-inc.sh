#!/bin/sh
# Whole production bodies; dtape resource services are provided by the fixture.
set -eu
root=$1
out=$2
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
sh "$here/microthread-inc.sh" "$root" "$out"
awk '
	/^DarlingServer::Thread::Thread\(UninitializedKernelThreadConstructorTag/ ||
	/^DarlingServer::Thread::~Thread\(/ { on = 1 }
	on { print }
	on && /^};?$/ { on = 0 }
' "$root/src/thread.cpp" >> "$out"
awk '
	/^struct KernelCleanupState / { on = 1 }
	/^static std::queue<std::function<void\(\)>> kernelAsyncRunnerQueue/ ||
	/^struct DarlingServer::KernelAsyncRunner / { on = 0; found = 1 }
	on { print }
	END { exit found ? 0 : 1 }
' "$root/src/thread.cpp" >> "$out"
sh "$here/extract-static.sh" "$root/src/thread.cpp" DarlingServer::Thread::resume >> "$out"
sh "$here/extract-static.sh" "$root/src/server.cpp" \
	DarlingServer::Server::prepareThread DarlingServer::Server::scheduleThread >> "$out"
