#!/bin/sh
# Whole registration guards, death and primary-resource release bodies.
set -eu
root=$1
out=$2
awk '
	/^DarlingServer::Process::PendingRegistration DarlingServer::Process::prepare\(/ ||
	/^void DarlingServer::Process::PendingRegistration::/ ||
	/^DarlingServer::Process::PendingRegistration::~PendingRegistration\(/ ||
	/^DarlingServer::Process::PendingRegistration& DarlingServer::Process::PendingRegistration::operator=/ ||
	/^DarlingServer::Process::~Process\(/ ||
	/^void DarlingServer::Process::notifyDead\(/ ||
	/^void DarlingServer::Process::_dispose\(/ ||
	/^void DarlingServer::Process::_releasePrimaryResources\(/ { on = 1 }
	on { print }
	on && /^};?$/ { on = 0 }
' "$root/src/process.cpp" > "$out"
awk '
	/^DarlingServer::Thread::PendingRegistration DarlingServer::Thread::prepare\(/ ||
	/^void DarlingServer::Thread::PendingRegistration::/ ||
	/^DarlingServer::Thread::PendingRegistration::~PendingRegistration\(/ ||
	/^DarlingServer::Thread::PendingRegistration& DarlingServer::Thread::PendingRegistration::operator=/ ||
	/^void DarlingServer::Thread::_initialize\(/ ||
	/^void DarlingServer::Thread::registerWithProcess\(/ ||
	/^DarlingServer::Thread::~Thread\(/ ||
	/^void DarlingServer::Thread::notifyDead\(/ ||
	/^void DarlingServer::Thread::_dispose\(/ ||
	/^dtape_spawn_port_actions_t\* DarlingServer::Thread::_takeSpawnPortsLocked\(/ ||
	/^void DarlingServer::Thread::_scheduleRelease\(/ ||
	/^void DarlingServer::Thread::_releasePrimaryResources\(/ { on = 1 }
	on { print }
	on && /^};?$/ { on = 0 }
' "$root/src/thread.cpp" >> "$out"

# The exact S2C pinning methods used by primary-resource retirement.
sh "$(dirname "$0")/extract-static.sh" "$root/src/thread.cpp" \
    DarlingServer::Thread::_s2cPin DarlingServer::Thread::_s2cUnpin \
    DarlingServer::Thread::_s2cRetire DarlingServer::Thread::_s2cWakeForDeath >> "$out"

# The wrapper owns pins; the fixture controls only the invoked operation body.
sh "$(dirname "$0")/extract-static.sh" "$root/src/thread.cpp" \
    DarlingServer::Thread::_s2cPerform >> "$out"
