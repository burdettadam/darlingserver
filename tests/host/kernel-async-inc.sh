#!/bin/sh
# Whole production async/cleanup/scheduler bodies; no rewritten implementation.
set -eu
root=$1
out=$2
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
sh "$here/kernel-cleanup-inc.sh" "$root" "$out"
awk '
	/^DarlingServer::Thread::Thread\(KernelThreadConstructorTag/ { on = 1 }
	on { print }
	on && /^};?$/ { on = 0 }
' "$root/src/thread.cpp" >> "$out"
awk '
	/^struct DarlingServer::KernelAsyncRunner / ||
	/^static std::queue<std::function<void\(\)>> kernelAsyncRunnerQueue/ { on = 1 }
	/^std::shared_ptr<DarlingServer::Thread> DarlingServer::Thread::threadForPort/ { on = 0; found = 1 }
	on { print }
	END { exit found ? 0 : 1 }
' "$root/src/thread.cpp" >> "$out"
sh "$here/extract-static.sh" "$root/src/thread.cpp" \
	DarlingServer::Thread::startKernelThread DarlingServer::Thread::terminate \
	DarlingServer::Thread::notifyDead DarlingServer::Thread::_dispose \
	DarlingServer::Thread::_scheduleRelease >> "$out"
if grep -q '^void DarlingServer::Thread::_releasePrimaryResources(' "$root/src/thread.cpp"; then
	sh "$here/extract-static.sh" "$root/src/thread.cpp" DarlingServer::Thread::_releasePrimaryResources >> "$out"
fi
sh "$here/extract-static.sh" "$root/src/thread.cpp" DarlingServer::Thread::kernelSync > "$out.sync"
if grep -q '^std::shared_ptr<DarlingServer::Server::PreparedThread> DarlingServer::Server::prepareThreadWake(' "$root/src/server.cpp"; then
	# The async source range includes runBlocking and its scoped wake path.
	# Use the production scheduler bodies, as for the permanent runner slots.
	sh "$here/extract-static.sh" "$root/src/server.cpp" \
		DarlingServer::Server::prepareThreadWake DarlingServer::Server::postThreadWake >> "$out"
fi

# The exact S2C pinning methods used by primary-resource retirement.
sh "$(dirname "$0")/extract-static.sh" "$root/src/thread.cpp" \
    DarlingServer::Thread::_s2cPin DarlingServer::Thread::_s2cUnpin \
    DarlingServer::Thread::_s2cRetire DarlingServer::Thread::_s2cWakeForDeath >> "$out"
