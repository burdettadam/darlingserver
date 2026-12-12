#!/bin/sh
# Whole ordinary Thread registration/retirement bodies, without rewriting them.
set -eu
root=$1
out=$2
awk '
	/^DarlingServer::Thread::Thread\(std::shared_ptr<Process>/ ||
	/^DarlingServer::Thread::PendingRegistration DarlingServer::Thread::prepare\(/ ||
	/^void DarlingServer::Thread::PendingRegistration::/ ||
	/^DarlingServer::Thread::PendingRegistration::~PendingRegistration\(/ ||
	/^DarlingServer::Thread::PendingRegistration& DarlingServer::Thread::PendingRegistration::operator=/ ||
	/^void DarlingServer::Thread::_initialize\(/ ||
	/^void DarlingServer::Thread::registerWithProcess\(/ ||
	/^DarlingServer::Thread::~Thread\(/ ||
	/^void DarlingServer::Thread::_dispose\(/ ||
	/^void DarlingServer::Thread::_releasePrimaryResources\(/ ||
	/^void DarlingServer::Thread::_scheduleRelease\(/ { on = 1; ++found }
	on { print }
	on && /^};?$/ { on = 0 }
	END { exit found >= 5 ? 0 : 1 }
' "$root/src/thread.cpp" > "$out"

# The exact S2C pinning methods used by primary-resource retirement.
sh "$(dirname "$0")/extract-static.sh" "$root/src/thread.cpp" \
    DarlingServer::Thread::_s2cPin DarlingServer::Thread::_s2cUnpin \
    DarlingServer::Thread::_s2cRetire DarlingServer::Thread::_s2cWakeForDeath >> "$out"
