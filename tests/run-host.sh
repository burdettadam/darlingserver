#!/bin/bash
# Usage: tests/run-host.sh <test> [source-root]
#
# Builds tests/host/<test>_test.cpp and runs it. No darlingserver build is needed.
#   message_*  links <source-root>/src/message.cpp, compiled unchanged (real sockets, real MessageQueue).
#   workqueue_*  header-only: includes <source-root>/internal-include/darlingserver/workers.hpp unchanged;
#              SINGLE_THREADED=0 builds it as the multi-threaded queue.
#   registry   includes the real Registry template with native locks and allocation-failure controls.
#   monitor_registration includes the actual native monitor registry with allocation failures.
#   vchroot    includes the real getter, setter, RPC methods and generated destructor;
#              checks replacement failures and path replies with native descriptors.
#   logging    links <source-root>/src/logging.cpp, compiled unchanged against stand-in server, process
#              and thread headers (tests/host/logging-stubs).
#   stack_pool links the actual StackPool with native mappings and allocation-denied cache returns.
#   call_*     includes Call::callFromMessage cut verbatim out of <source-root>/src/call.cpp
#              (tests/host/extract-function.py) against stand-in types (tests/host/call_stubs.hpp).
#   system_config  links <source-root>/src/system-config.cpp and duct-tape/src/csr.c, compiled unchanged;
#              <sys/csr.h> comes from the imported XNU headers.
#   task_credentials / task_credential_tokens / credential_operations / credential_pairs / credential_token_readers / credential_taint / credential_exec_plans
#              link the real task credential state with a pthread task lock.
#   task_construction uses actual task creation/attachment and credentials with host IPC/VM objects.
#   process_credentials links that implementation to the real Process::credentials method,
#              with a forced task replacement while the credential operation waits.
#   legacy_uidgid uses the same fixture with the real legacy query/rejection handler.
#   mach_sq_attach checks global refusal before allocation through the real handler.
#   credential_taint_query uses the same fixture with the real taint RPC and generated declarations.
#   process_memory compiles the real Process memory helpers and uses Linux process_vm_*v
#              against private host mappings, including a positive short page-boundary transfer.
#   guest_uid uses the same fixture with the current-task effective UID reader.
#   identity_readers compiles the actual authorization consumers and existing policy rules.
#   supplementary_groups exercises the real group RPC and current-task permission boundary.
#   process_fork_architecture  includes the Process constructor cut out of <source-root>/src/process.cpp
#              (tests/host/process-ctor-inc.sh); checks architecture and native lifetime descriptor ownership.
#   process_region_lookup  includes Process's region lookup and residency bodies cut out of
#              <source-root>/src/process.cpp (tests/host/extract-static.sh) with the maps helpers they call, and checks
#              that a lookup of an unmapped address is answered without reading the maps text, every lookup enters
#              owned work, explicit requests remain observable, and retired/refused selections cannot publish.
#              A Process stand-in looks up this process.
#              PROCESS_REGION_LOOKUP_SOURCE selects one frozen process.cpp for before/after comparisons.
#   process_state  includes closeInheritedFds() and sanitizeProcessState() cut out of
#              <source-root>/src/darlingserver.cpp (tests/host/extract-static.sh).
#   prefix_preinit  includes openDirBelowWalk(), openDirBelow(), wipeDir() and darlingPreInit() cut out of <source-root>/src/darlingserver.cpp
#              (tests/host/extract-static.sh) and runs them on prefixes in a private directory, then,
#              where user namespaces allow it, on prefixes with mounts under /var/run; a second build without
#              SYS_openat2 runs the same checks through the openat walk.
#   launchd_handshake  includes sendReadyByte() and readReadyByte() cut out of
#              <source-root>/src/darlingserver.cpp (tests/host/extract-static.sh).
#   overlay_usable  includes overlayIsUsable(), mountOverlayfs() and showImageDirectoriesInPrefix() cut out of <source-root>/src/darlingserver.cpp
#              (tests/host/extract-static.sh): injected errors, and real overlays in a new user namespace.
#   guest_core_limit  includes guestCoreLimit() cut out of <source-root>/src/darlingserver.cpp
#              (tests/host/extract-static.sh) and crashes a child under the limit it gives.
#   hw_breakpoints  links <source-root>/src/hw-breakpoints.cpp, compiled unchanged; arms real perf breakpoint events
#              on itself where the host allows them, and skips those checks where it does not.
#   socket_path_length  includes checkSocketPathLength() cut out of <source-root>/src/server.cpp
#              (tests/host/extract-static.sh); paths under, at and over the sun_path limit.
#   prefix_setup  links <source-root>/src/prefix-setup.cpp, compiled unchanged, and runs it as the
#              current (unprivileged) user in a private directory.
#   run_mode  links <source-root>/src/run-mode.cpp, compiled unchanged; checks the mode decision, in
#              children that make their own user namespaces, and the libexec override rule.
#   thread_discovery  includes findThreadByStackHint() cut out of <source-root>/src/thread.cpp
#              (tests/host/extract-static.sh) and runs it against the threads of a child process.
#   thread_id_lookup  includes readInnermostNSpid(), probeThreadByNSID() and scanThreadByNSID() cut out of
#              <source-root>/src/thread.cpp and looks up the threads of a child in its own PID namespace.
#   kernel_sync includes Thread::kernelSync() cut out of <source-root>/src/thread.cpp;
#              checks native early completion and controlled notification lifetime ordering.
#   voucher_ledger  includes thread_replace_voucher() and what uses it cut out of <source-root>/duct-tape/src/thread.c
#              (tests/host/extract-static.sh); checks that the old voucher's ledger is billed before the voucher goes.
#   kqchan_send_stall  includes Kqchan::setup() and the send methods cut out of <source-root>/src/kqchan.cpp
#              (tests/host/kqchan-send-inc.sh) with the real <source-root>/src/message.cpp and the monitor registry
#              from src/server.cpp; sendmmsg() fails with ENOBUFS and ENOMEM on request, and a native epoll loop dispatches monitors.
#   microthread_migration  includes the scheduler, continuation, suspend and return functions cut out of
#              <source-root>/src/thread.cpp (tests/host/microthread-inc.sh) and migrates a microthread across OS threads.
#   thread_death  includes Thread::notifyDead(), _scheduleRelease() and the scheduler cut out of <source-root>/src/thread.cpp;
#              a worker ends the active call and the thread is released while notifyDead() runs.
#   blocking_offload  includes Thread::runBlocking() and the scheduler, suspend and resume functions cut out of
#              <source-root>/src/thread.cpp with the real workers.hpp, and checks that calls go on while one call's
#              blocking work runs and scoped retirement preserves native ownership until return;
#              BENCH="<seconds> [calls]" also prints a latency benchmark.
#   iosurface_registry  links <source-root>/src/iosurface.cpp, compiled unchanged.
#   platform_identity  links <source-root>/src/platform-identity.cpp, compiled unchanged, and the host's libcrypto.
#   filesystem_authority runs the single standalone aggregate covering actual records,
#              accounting, native authority operations and accumulated path-bound controls.
#              FILESYSTEM_AUTHORITY_SANITIZE=1 enables that runner's ASan/UBSan build.
#   code_signing  links <source-root>/src/code-signing.cpp and trust-store.cpp with the parser and runs
#              against tests/fixtures/codesign; also checks what tools/dc-trustcache.py writes.
#   launch_category  links <source-root>/src/code-signing.cpp twice: unchanged, and with a root certificate made
#              for the run in place of Apple's; checks which certificate chains count as Developer ID.
#   codesign   links <source-root>/src/codesign (the code signature parser), compiled unchanged, the host's
#              libcrypto and libxml2, and runs against tests/fixtures/codesign of this checkout.
# SANITIZE overrides the sanitizer list (ASan needs far more address space than `ulimit -v` allows).
# <source-root> defaults to this checkout; pass a checkout or `git archive` of another revision to
# run the same test against it (that is how a test is shown to fail before its fix).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
test=$1
root=$(cd "${2:-$here/..}" && pwd)
cxx=${CXX:-c++}
cc=${CC:-cc}
work=$(mktemp -d)
arg=$work
trap 'rm -rf "$work"' EXIT

flags="-std=c++17 -g -O0 -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined -I$root/internal-include"
case $test in
	recorded_stat_projection)
		$cxx $flags -Wall -Wextra -Werror -Wno-attributes -I"$root/include" -I"$root/duct-tape/include" \
			-o "$work/t" "$here/host/recorded_stat_projection_test.cpp"
		;;
	credential_transition)
		$cc -std=gnu11 -g -O0 -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined \
			-I"$root/duct-tape/src" -I"$root/duct-tape/include" -I"$root/include" \
			-o "$work/t" "$here/host/credential_transition_test.c"
		;;
	filesystem_authority)
		# Keep one aggregate standalone entry; CTest registers its four binaries.
		sh "$here/run-filesystem-authority.sh" "$root"
		exit $?
		;;
	filesystem_path)
		# Two actual-source pathname drivers, with real native identity prerequisites.
		sh "$here/run-filesystem-path.sh" "$root"
		exit $?
		;;
	filesystem_identity_profile)
		sh "$here/run-filesystem-identity-profile.sh" "$root"
		exit $?
		;;
	filesystem_path_mutations)
		sh "$here/run-filesystem-path-mutations.sh" "$root"
		exit $?
		;;
	image_generation_authority)
		sh "$here/run-image-generation-authority.sh" "$root"
		exit $?
		;;
	registry)
		registry_flags=
		if grep -q 'BeforePublication' "$root/internal-include/darlingserver/registry.hpp"; then
			registry_flags=-DREGISTRY_BEFORE_PUBLICATION=1
		fi
		$cxx -I"$here/host/registry-stubs" $flags $registry_flags -Wall -Wextra -Werror -pthread \
			-o "$work/t" "$here/host/registry_test.cpp"
		;;
	task_construction)
		sh "$here/host/task-construction-inc.sh" "$root" "$work/task_construction.inc"
		$cc -std=gnu11 -g -O0 -pthread -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined \
			-I"$here/host/task-construction-stubs" -I"$here/host/credentials-stubs" \
			-I"$root/duct-tape/include" -I"$root/include" -DTASK_CONSTRUCTION_INC="\"$work/task_construction.inc\"" \
			-o "$work/t" "$here/host/task_construction_test.c" "$root/duct-tape/src/task-credentials.c"
		;;
	task_credentials|task_credential_tokens|credential_operations|credential_pairs|credential_token_readers|credential_taint|credential_exec_plans)
		credential_test_source=$test
		if [ "$test" = credential_operations ]; then credential_test_source=task_credentials; arg=operations; fi
		if [ "$test" = credential_token_readers ]; then credential_test_source=task_credentials; arg=readers; fi
		if [ "$test" = credential_taint ]; then credential_test_source=task_credentials; arg=taint; fi
		if [ "$test" = credential_exec_plans ]; then credential_test_source=task_credentials; arg=exec-plans; fi
		$cc -std=gnu11 -g -O0 -pthread -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined \
			-I"$here/host/credentials-stubs" -I"$root/duct-tape/include" -I"$root/include" -o "$work/t" \
			"$here/host/${credential_test_source}_test.c" "$root/duct-tape/src/task-credentials.c"
		;;
	message_*)
		$cxx $flags -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/message.cpp" "$here/host/log_stub.cpp"
		;;
	workqueue_*)
		echo "#define LIBEXEC_PATH \"/usr/local/libexec/darling\"" > "$work/darling-config.h" # config.hpp only needs these two names
		$cxx $flags -I"$work" -pthread -DDSERVER_SINGLE_THREADED=${SINGLE_THREADED:-1} -o "$work/t" "$here/host/${test}_test.cpp"
		;;

	stack_pool)
		$cxx $flags -Wall -Wextra -Werror -pthread -o "$work/t" \
			"$here/host/stack_pool_test.cpp" "$root/src/stack-pool.cpp"
		;;
	monitor_registration)
		sh "$here/run-monitor-registration.sh" "$cxx" "$root"
		exit 0
		;;
	vchroot)
		sh "$here/host/vchroot-inc.sh" "$root" "$work/vchroot"
		$cxx $flags -Wall -Wextra -Werror -pthread -I"$work/vchroot/include" \
			-DVCHROOT_PROCESS_INC="\"$work/vchroot/process.inc\"" -DVCHROOT_CALL_INC="\"$work/vchroot/call.inc\"" \
			-DVCHROOT_DESTRUCTOR_INC="\"$work/vchroot/destructor.inc\"" -DVCHROOT_UTILITY_SOURCE="\"$root/src/utility.cpp\"" \
			-o "$work/t" "$here/host/vchroot_test.cpp"
		;;
	kqchan_send_stall)
		sh "$here/host/monitor-registration-inc.sh" "$root" "$work/monitor_registration.inc"
		sh "$here/host/kqchan-send-inc.sh" "$root" "$work/kqchan_send.inc"
		$cxx -I"$here/host/kqchan-stubs" $flags -pthread -DMONITOR_REGISTRATION_INC="\"$work/monitor_registration.inc\"" \
			-DKQCHAN_SEND_INC="\"$work/kqchan_send.inc\"" -o "$work/t" "$here/host/${test}_test.cpp" \
			"$root/src/message.cpp" "$root/src/utility.cpp" "$here/host/log_stub.cpp"
		;;
	hw_breakpoints)
		$cxx $flags -I"$root/duct-tape/include" -o "$work/t" \
			"$here/host/${test}_test.cpp" "$root/src/hw-breakpoints.cpp"
		;;
	logging)
		$cxx -I"$here/host/logging-stubs" $flags -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/logging.cpp"
		;;

	call_*)
		python3 "$here/host/extract-function.py" "$root/src/call.cpp" "$work/call.inc"
		call_flags=
		if grep -q 'Thread::PendingRegistration pendingThread' "$root/src/call.cpp"; then
			call_flags=-DCALL_THREAD_PENDING=1
		fi
		if [ "$test" = call_fork_checkin ]; then
			call_flags="$call_flags -DDARLING_TEST_FORK_BIRTH=1"
		fi
		$cxx $flags $call_flags -I"$root/include" -I"$here/host" -DCALL_FROM_MESSAGE_INC="\"$work/call.inc\"" -o "$work/t" \
			"$here/host/${test}_test.cpp" "$root/src/utility.cpp"
		;;
	system_config)
		# -idirafter: only headers the host lacks (sys/csr.h, sys/appleapiopts.h) come from XNU
		xnu="-I$root/include -I$root/duct-tape/include -idirafter $root/duct-tape/xnu/bsd"
		$cc -g -O0 -fsanitize=${SANITIZE:-address,undefined} $xnu -c -o "$work/csr.o" "$root/duct-tape/src/csr.c"
		$cxx $flags $xnu -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/system-config.cpp" "$work/csr.o"
		;;
	process_fork_architecture)
		sh "$here/host/process-ctor-inc.sh" "$root" "$work/process_ctor.inc"
		process_fd_flags=
		if grep -q 'Architecture architecture, FD pipe' "$root/src/process.cpp"; then
			process_fd_flags=-DPROCESS_OWNS_LIFETIME_FD=1
		fi
		if grep -q '^DarlingServer::Process::PendingRegistration DarlingServer::Process::prepare(' "$root/src/process.cpp"; then
			process_fd_flags="$process_fd_flags -DPROCESS_TWO_PHASE=1"
		fi
		$cxx $flags $process_fd_flags -DPROCESS_CTOR_INC="\"$work/process_ctor.inc\"" -o "$work/t" \
			"$here/host/${test}_test.cpp" "$root/src/utility.cpp"
		;;
	process_memory)
		"$here/host/extract-static.sh" "$root/src/process.cpp" \
			DarlingServer::Process::_readOrWriteMemory DarlingServer::Process::readMemory DarlingServer::Process::writeMemory \
			> "$work/process_memory.inc"
		$cxx $flags -I"$root/include" -DPROCESS_MEMORY_INC="\"$work/process_memory.inc\"" -o "$work/t" \
			"$here/host/process_memory_test.cpp" "$here/host/log_stub.cpp" \
			"$root/src/retained-image-memory.cpp" "$root/src/utility.cpp"
		;;
	process_credentials|legacy_uidgid|credential_taint_query|guest_uid|supplementary_groups)
		if [ "$test" = credential_taint_query ]; then arg=taint; fi
		if [ "$test" = legacy_uidgid ]; then arg=legacy; fi
		if [ "$test" = guest_uid ]; then arg=uid; fi
		if [ "$test" = supplementary_groups ]; then arg=groups; fi
		"$here/host/extract-static.sh" "$root/src/process.cpp" DarlingServer::Process::credentials > "$work/process_credentials.inc"
		"$here/host/extract-static.sh" "$root/src/call.cpp" DarlingServer::Call::Uidgid::processCall > "$work/uidgid_call.inc"
		"$here/host/extract-static.sh" "$root/src/process.cpp" DarlingServer::Process::guestUID > "$work/guest_uid.inc"
		"$here/host/extract-static.sh" "$root/src/call.cpp" DarlingServer::Call::CredentialTaint::processCall > "$work/credential_taint_call.inc"
		"$here/host/extract-static.sh" "$root/src/process.cpp" DarlingServer::Process::groups DarlingServer::Process::setGroups > "$work/process_groups.inc"
		"$here/host/extract-static.sh" "$root/src/call.cpp" DarlingServer::Call::Groups::processCall > "$work/groups_call.inc"
		python3 -I "$root/scripts/generate-rpc-wrappers.py" "$work/include/darlingserver/rpc.h" \
			"$work/internal-include/darlingserver/rpc.internal.h" "$work/src/rpc.c" '"rpc_hooks.h"'
		$cc -std=gnu11 -g -O0 -pthread -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined \
			-I"$here/host/credentials-stubs" -I"$root/duct-tape/include" -I"$root/include" \
			-c -o "$work/task-credentials.o" "$root/duct-tape/src/task-credentials.c"
		$cxx $flags -pthread -I"$work/include" -I"$here/host/credentials-stubs" -I"$root/duct-tape/include" -I"$root/include" \
			-DPROCESS_CREDENTIALS_INC="\"$work/process_credentials.inc\"" \
			-DUIDGID_CALL_INC="\"$work/uidgid_call.inc\"" \
			-DGUEST_UID_INC="\"$work/guest_uid.inc\"" \
			-DCREDENTIAL_TAINT_CALL_INC="\"$work/credential_taint_call.inc\"" -DPROCESS_GROUPS_INC="\"$work/process_groups.inc\"" -DGROUPS_CALL_INC="\"$work/groups_call.inc\"" -o "$work/t" \
			"$here/host/process_credentials_test.cpp" "$work/task-credentials.o"
		;;
	identity_readers)
		sh "$here/host/identity-readers-inc.sh" "$root" "$work/identity_readers.inc"
		$cc -g -O0 -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined \
			-I"$root/duct-tape/include" -idirafter "$root/duct-tape/xnu/bsd" \
			-c -o "$work/csr.o" "$root/duct-tape/src/csr.c"
		$cxx $flags -I"$root/include" -I"$root/duct-tape/include" \
			-idirafter "$root/duct-tape/xnu/osfmk" -idirafter "$root/duct-tape/xnu/bsd" \
			-DIDENTITY_READERS_INC="\"$work/identity_readers.inc\"" -o "$work/t" \
			"$here/host/identity_readers_test.cpp" "$work/csr.o"
		;;
	fork_reservation|fork_issuer)
		if [ "$test" = fork_issuer ]; then arg=issuer; fi
		$cxx -I"$here/host/fork-stubs" -I"$here/host/credentials-stubs" $flags -pthread -I"$root/duct-tape/include" -o "$work/t" \
			"$here/host/fork_reservation_test.cpp" "$root/src/fork-reservation.cpp" "$root/src/utility.cpp" \
			"$root/src/message.cpp" "$here/host/log_stub.cpp"
		;;
	native_fork_birth)
		$cxx $flags -pthread -Wl,--wrap=waitpid -DDARLING_TEST_FORK_BIRTH=1 -o "$work/t" "$here/host/native_fork_birth_test.cpp" "$root/src/native-fork-birth.cpp"
		;;
	ordinary_fork)
		$cxx $flags -o "$work/t" "$here/host/ordinary_fork_test.cpp"
		;;
	fork_completion)
		$cxx -I"$here/host/fork-stubs" -I"$here/host/credentials-stubs" $flags -pthread -I"$root/duct-tape/include" -o "$work/t" \
			"$here/host/${test}_test.cpp" "$root/src/fork-reservation.cpp" "$root/src/utility.cpp"
		;;
	fork_snapshot)
		for source in task-credentials task-fork-credentials; do
			$cc -std=gnu11 -g -O0 -pthread -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined \
				-I"$here/host/credentials-stubs" -I"$root/duct-tape/include" -I"$root/include" \
				-c -o "$work/$source.o" "$root/duct-tape/src/$source.c"
		done
		$cxx -I"$here/host/fork-stubs" -I"$here/host/credentials-stubs" $flags -pthread \
			-I"$root/duct-tape/include" -I"$root/include" -o "$work/t" \
			"$here/host/${test}_test.cpp" "$root/src/process-fork.cpp" "$work/task-credentials.o" "$work/task-fork-credentials.o"
		;;
	mach_sq_attach)
		"$here/host/extract-static.sh" "$root/src/call.cpp" DarlingServer::Call::MachSqAttach::processCall > "$work/mach_sq_attach.inc"
		$cxx $flags -I"$root/include" -DMACH_SQ_ATTACH_INC="\"$work/mach_sq_attach.inc\"" \
			-o "$work/t" "$here/host/mach_sq_attach_test.cpp"
		;;
	process_region_lookup)
		region_source=${PROCESS_REGION_LOOKUP_SOURCE:-$root/src/process.cpp}
		"$here/host/extract-static.sh" "$region_source" parseMapsLine procmapQuery procmapProtection > "$work/process_maps.inc"
		"$here/host/extract-static.sh" "$region_source" DarlingServer::Process::_selectBlockingImageWork \
			DarlingServer::Process::_blockingImageWorkCurrentLocked \
			DarlingServer::Process::_queryRegion DarlingServer::Process::memoryRegionInfo \
			DarlingServer::Process::getNextRegion DarlingServer::Process::_scanSmaps \
			DarlingServer::Process::regionResidency DarlingServer::Process::changeProtection > "$work/region_lookup.inc"
		grep -h '^static constexpr uintptr_t procmapGateAreaLowest' "$region_source" > "$work/region_consts.inc"
		$cxx $flags -I"$root/src" -DPROCESS_MAPS_INC="\"$work/process_maps.inc\"" \
			-DREGION_CONSTS_INC="\"$work/region_consts.inc\"" -DREGION_LOOKUP_INC="\"$work/region_lookup.inc\"" \
			-o "$work/t" "$here/host/${test}_test.cpp"
		;;
	process_state)
		"$here/host/extract-static.sh" "$root/src/darlingserver.cpp" closeInheritedFds sanitizeProcessState > "$work/process_state.inc"
		$cxx $flags -DPROCESS_STATE_INC="\"$work/process_state.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	prefix_preinit)
		"$here/host/extract-static.sh" "$root/src/darlingserver.cpp" openDirBelowWalk openDirBelow wipeDir darlingPreInit > "$work/prefix_preinit.inc"
		$cxx $flags -DPREFIX_PREINIT_INC="\"$work/prefix_preinit.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		"$work/t" "$work"
		"$work/t" mounts "$work" || [ $? = 77 ]
		$cxx $flags -DPREFIX_PREINIT_NO_OPENAT2 -DPREFIX_PREINIT_INC="\"$work/prefix_preinit.inc\"" -o "$work/t_walk" "$here/host/${test}_test.cpp"
		"$work/t_walk" "$work"
		exit
		;;
	launchd_handshake)
		"$here/host/extract-static.sh" "$root/src/darlingserver.cpp" sendReadyByte readReadyByte > "$work/launchd_handshake.inc"
		$cxx $flags -DLAUNCHD_HANDSHAKE_INC="\"$work/launchd_handshake.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	overlay_usable)
		"$here/host/extract-static.sh" "$root/src/darlingserver.cpp" overlayIsUsable checkImageSource mountOverlayfs showImageDirectoriesInPrefix > "$work/overlay_usable.inc"
		$cxx $flags -DOVERLAY_USABLE_INC="\"$work/overlay_usable.inc\"" -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/prefix-setup.cpp" \
			"$root/src/startup-directories.cpp" "$root/src/filesystem-object.cpp" "$root/src/utility.cpp"
		;;
	guest_core_limit)
		"$here/host/extract-static.sh" "$root/src/darlingserver.cpp" guestCoreLimit > "$work/guest_core_limit.inc"
		$cxx $flags -DGUEST_CORE_LIMIT_INC="\"$work/guest_core_limit.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	socket_path_length)
		"$here/host/extract-static.sh" "$root/src/server.cpp" DarlingServer::checkSocketPathLength > "$work/socket_path_length.inc"
		$cxx $flags -DSOCKET_PATH_LENGTH_INC="\"$work/socket_path_length.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	hw_breakpoints)
		$cxx $flags -Wall -Wextra -Werror -I"$root/duct-tape/include" -o "$work/t" \
			"$here/host/${test}_test.cpp" "$root/src/hw-breakpoints.cpp"
		;;
	prefix_setup)
		$cxx $flags -DPREFIX_SETUP_SOURCE_CONTROLS=1 -Wl,--wrap=fstatat \
			-o "$work/t" "$here/host/${test}_test.cpp" "$root/src/prefix-setup.cpp"
		;;
	run_mode)
		echo "#define LIBEXEC_PATH \"/usr/local/libexec/darling\"" > "$work/darling-config.h"
		$cxx $flags -I"$work" -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/run-mode.cpp"
		;;
	thread_id_lookup)
		grep '^#define THREAD_ID_PROBE_WINDOW ' "$root/src/thread.cpp" > "$work/thread_id_lookup.inc"
		"$here/host/extract-static.sh" "$root/src/thread.cpp" readInnermostNSpid probeThreadByNSID scanThreadByNSID >> "$work/thread_id_lookup.inc"
		$cxx $flags -pthread -DTHREAD_ID_LOOKUP_INC="\"$work/thread_id_lookup.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	thread_discovery)
		"$here/host/extract-static.sh" "$root/src/thread.cpp" findThreadByStackHint > "$work/thread_discovery.inc"
		$cxx $flags -pthread -DTHREAD_DISCOVERY_INC="\"$work/thread_discovery.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	thread_registration)
		sh "$here/host/thread-registration-inc.sh" "$root" "$work/thread_registration.inc"
		thread_phase=0
		if grep -q '^DarlingServer::Thread::PendingRegistration DarlingServer::Thread::prepare(' "$root/src/thread.cpp"; then
			thread_phase=1
		fi
		$cxx -I"$here/host/registry-stubs" $flags -Wall -Wextra -Werror -Wno-unused-function -Wno-sign-compare -pthread -DTHREAD_TWO_PHASE=$thread_phase \
			-DTHREAD_REGISTRATION_INC="\"$work/thread_registration.inc\"" \
			-o "$work/t" "$here/host/thread_registration_test.cpp"
		;;
	ordinary_lifetime)
		sh "$here/host/ordinary-lifetime-inc.sh" "$root" "$work/ordinary_lifetime.inc"
		$cxx -I"$here/host/registry-stubs" $flags -pthread \
			-DORDINARY_LIFETIME_INC="\"$work/ordinary_lifetime.inc\"" \
			-o "$work/t" "$here/host/ordinary_lifetime_test.cpp" "$root/src/message.cpp" "$here/host/log_stub.cpp"
		;;
	machport_admission)
		sh "$here/host/machport-admission-inc.sh" "$root" "$work/machport_admission.inc"
		machport_flags=
		if grep -q '^static int kqchanMachPortWithThread(' "$root/src/kqchan.cpp"; then machport_flags=-DIMPERSONATION_SCOPED=1; fi
		$cxx $flags -pthread -I"$root/include" $machport_flags \
			-DMACHPORT_ADMISSION_INC="\"$work/machport_admission.inc\"" \
			-o "$work/t" "$here/host/machport_admission_test.cpp"
		;;
	kernel_sync)
		"$here/host/extract-static.sh" "$root/src/thread.cpp" DarlingServer::Thread::kernelSync > "$work/kernel_sync.inc"
		$cxx $flags -Wall -Wextra -Werror -pthread -DKERNEL_SYNC_INC="\"$work/kernel_sync.inc\"" \
			-o "$work/t" "$here/host/kernel_sync_test.cpp"
		;;
	voucher_ledger)
		"$here/host/extract-static.sh" "$root/duct-tape/src/thread.c" bank_swap_thread_bank_ledger thread_replace_voucher \
			thread_set_mach_voucher thread_set_voucher_name > "$work/voucher_ledger.inc"
		$cxx $flags -Wall -Wextra -Werror -I"$work" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	microthread_migration)
		sh "$here/host/microthread-inc.sh" "$root" "$work/microthread.inc"
		# Optimized ucontext migration is the contract; ASan requires a different fiber protocol.
		$cxx -std=c++17 -O2 -g -pthread -DMICROTHREAD_INC="\"$work/microthread.inc\"" \
			-o "$work/t" "$here/host/${test}_test.cpp"
		;;
	kernel_cleanup|kernel_async|ordinary_lifetime_scheduler|impersonation_admission)
		kernel_control_name=$(printf '%s' "$test" | tr _ -)
		sh "$here/host/${kernel_control_name}-inc.sh" "$root" "$work/${test}.inc"
		libsimple_root=$(cd "${LIBSIMPLE_ROOT:-$root/../../libsimple}" && pwd)
		kernel_control_flags="-DKERNEL_CLEANUP_INC=\"$work/${test}.inc\""
		kernel_control_extra_source=
		if [ "$test" = kernel_async ]; then
			kernel_control_flags="-DKERNEL_ASYNC_INC=\"$work/${test}.inc\" -DKERNEL_SYNC_INC=\"$work/${test}.inc.sync\""
			kernel_control_extra_source="$here/host/kernel_sync_lifetime_control.cpp"
			if grep -q '^struct DarlingServer::KernelAsyncRunner ' "$root/src/thread.cpp"; then
				kernel_control_flags="$kernel_control_flags -DKERNEL_ASYNC_PREPARED=1"
			fi
		elif [ "$test" = ordinary_lifetime_scheduler ]; then
			kernel_control_flags="-DORDINARY_LIFETIME_SCHEDULER_INC=\"$work/${test}.inc\""
		elif [ "$test" = impersonation_admission ]; then
			kernel_control_flags="-DIMPERSONATION_ADMISSION_INC=\"$work/${test}.inc\""
		fi
		if grep -q '^int DarlingServer::Thread::withImpersonation(' "$root/src/thread.cpp"; then
			kernel_control_flags="$kernel_control_flags -DIMPERSONATION_SCOPED=1"
		fi
		echo '#define LIBEXEC_PATH "/usr/local/libexec/darling"' > "$work/darling-config.h"
		# Like microthread_migration this uses native ucontext, not ASan's
		# different fiber protocol. UBSan still checks the compiled bodies.
		$cc -std=gnu11 -O2 -g -fsanitize=undefined -fno-sanitize-recover=undefined \
			-DLIBSIMPLE_LINUX=1 -I"$libsimple_root/include" -c "$libsimple_root/src/lock.c" -o "$work/lock.o"
		$cxx -std=c++17 -O2 -g -pthread -fsanitize=undefined -fno-sanitize-recover=undefined \
			-I"$root/internal-include" -I"$libsimple_root/include" -I"$work" -DDSERVER_SINGLE_THREADED=${SINGLE_THREADED:-1} \
			$kernel_control_flags \
			-o "$work/t" "$here/host/${test}_test.cpp" $kernel_control_extra_source "$work/lock.o"
		;;
	thread_death)
		sh "$here/host/microthread-inc.sh" "$root" "$work/microthread.inc"
		sh "$here/host/extract-static.sh" "$root/src/thread.cpp" DarlingServer::Thread::resume \
			DarlingServer::Thread::notifyDead DarlingServer::Thread::_scheduleRelease DarlingServer::Thread::_releasePrimaryResources >> "$work/microthread.inc"
		$cxx -std=c++17 -O2 -g -pthread -DMICROTHREAD_INC="\"$work/microthread.inc\"" \
			-o "$work/t" "$here/host/${test}_test.cpp"
		;;
	blocking_offload)
		sh "$here/host/blocking-offload-inc.sh" "$root" "$work/microthread.inc"
		echo "#define LIBEXEC_PATH \"/usr/local/libexec/darling\"" > "$work/darling-config.h"
		# no sanitizers, as for microthread_migration; BENCH="<seconds> [calls]" also runs the benchmark
		$cxx -std=c++17 -O2 -g -pthread -I"$root/internal-include" -I"$work" -DDSERVER_SINGLE_THREADED=${SINGLE_THREADED:-1} \
			-DMICROTHREAD_INC="\"$work/microthread.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		"$work/t" ${BENCH:+bench $BENCH}
		exit
		;;
	iosurface_registry)
		$cxx $flags -I"$root/include" -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/iosurface.cpp"
		;;
	platform_identity)
		$cxx $flags -I"$root/include" -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/platform-identity.cpp" -lcrypto
		;;
	codesign)
		# -idirafter: only <kern/cs_blobs.h> comes from XNU
		$cc -std=gnu11 -g -O0 -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined \
			-I"$root/include" -idirafter "$root/duct-tape/xnu/osfmk" $(pkg-config --cflags libxml-2.0) -o "$work/t" \
			"$here/host/${test}_test.c" "$root/src/codesign/dc_codesign.c" "$root/src/codesign/dc_entitlements.c" \
			-lcrypto $(pkg-config --libs libxml-2.0)
		arg=$here/fixtures/codesign
		;;
	code_signing)
		# src/code-signing.cpp and src/trust-store.cpp with the parser and duct-tape/src/csr.c, compiled
		# unchanged; only <kern/cs_blobs.h> and <sys/csr.h> come from XNU. The trust store that
		# tools/dc-trustcache.py writes is checked too when python3 and openssl are there.
		xnu="-I$root/include -I$root/duct-tape/include -idirafter $root/duct-tape/xnu/osfmk -idirafter $root/duct-tape/xnu/bsd"
		san="-fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined"
		$cc -std=gnu11 -g -O0 $san $xnu $(pkg-config --cflags libxml-2.0) -c "$root/src/codesign/dc_codesign.c" -o "$work/dc_codesign.o"
		$cc -std=gnu11 -g -O0 $san $xnu $(pkg-config --cflags libxml-2.0) -c "$root/src/codesign/dc_entitlements.c" -o "$work/dc_entitlements.o"
		$cc -g -O0 $san $xnu -c "$root/duct-tape/src/csr.c" -o "$work/csr.o"
		$cxx $flags $xnu -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/code-signing.cpp" "$root/src/trust-store.cpp" \
			"$work/dc_codesign.o" "$work/dc_entitlements.o" "$work/csr.o" -lcrypto $(pkg-config --libs libxml-2.0)
		mkdir "$work/data"
		set -- "$here/fixtures/codesign" "$work/data"
		if command -v python3 >/dev/null && command -v openssl >/dev/null; then
			tool=$root/tools/dc-trustcache.py
			python3 "$tool" genkey "$work/tool.key" >/dev/null
			python3 "$tool" add "$work/tool-store" 1e010f88a0f10df1da428fb53fad98a1637453ba --key "$work/tool.key" >/dev/null
			python3 "$tool" add "$work/tool-store" c3e41403df5753a157520767cbf90e56d9ffa33f --key "$work/tool.key" >/dev/null
			python3 "$tool" verify "$work/tool-store" --pub "$work/tool.pub" >/dev/null
			set -- "$@" "$work/tool-store" "$work/tool.pub"
		fi
		"$work/t" "$@"
		exit
		;;
	launch_category)
		xnu="-I$root/include -I$root/duct-tape/include -idirafter $root/duct-tape/xnu/osfmk -idirafter $root/duct-tape/xnu/bsd"
		san="-fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined"
		$cc -std=gnu11 -g -O0 $san $xnu $(pkg-config --cflags libxml-2.0) -c "$root/src/codesign/dc_codesign.c" -o "$work/dc_codesign.o"
		$cc -std=gnu11 -g -O0 $san $xnu $(pkg-config --cflags libxml-2.0) -c "$root/src/codesign/dc_entitlements.c" -o "$work/dc_entitlements.o"
		$cc -g -O0 $san $xnu -c "$root/duct-tape/src/csr.c" -o "$work/csr.o"
		objects="$work/dc_codesign.o $work/dc_entitlements.o $work/csr.o -lcrypto $(pkg-config --libs libxml-2.0)"
		$cxx $flags $xnu -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/code-signing.cpp" $objects
		"$work/t" forged "$work/root.pem"
		# the second build finds its root next to the copied source file
		mkdir -p "$work/test-root/codesign"
		{ echo 'static constexpr char appleSigningRoots[] = R"PEM('; sed '/END CERTIFICATE/q' "$work/root.pem"; echo ')PEM";'; } \
			> "$work/test-root/codesign/apple-signing-roots.inc"
		cp "$root/src/code-signing.cpp" "$work/test-root/"
		$cxx $flags $xnu -o "$work/t" "$here/host/${test}_test.cpp" "$work/test-root/code-signing.cpp" $objects
		"$work/t" trusted "$work/root.pem"
		exit
		;;
	*)
		echo "unknown test: $test" >&2
		exit 2
		;;
esac
"$work/t" "$arg"
