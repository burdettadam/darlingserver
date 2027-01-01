# Host unit tests (tests/host), built with darlingserver and run by `ctest`. Nothing here is
# installed. tests/run-host.sh and tests/run-*.sh build the same programs by hand, with sanitizers,
# and can run them against another source tree.

set(host ${CMAKE_CURRENT_SOURCE_DIR}/host)
set(root ${CMAKE_CURRENT_SOURCE_DIR}/..)
set(gen ${CMAKE_CURRENT_BINARY_DIR}/generated)
set(process_parts
	${root}/src/process-checkin.inc ${root}/src/process-replacement.inc ${root}/src/process-admission.inc
	${root}/src/process-completion.inc ${root}/src/process-checkout.inc
	${root}/src/process-startup.inc ${root}/src/process-credentials.inc)

include("${host}/../HostTest.cmake")
include("${CMAKE_CURRENT_SOURCE_DIR}/exec/targets.cmake")

# tests that compile the real source files unchanged

# All seven message contracts compile the same two implementation files with
# identical flags and directory-level definitions. Reuse objects only in this
# homogeneous group; each test keeps its original executable and CTest entry.
option(DSERVER_MESSAGE_TEST_OBJECT_REUSE "Share identical native message-test objects" ON)
set(message_test_sources ${root}/src/message.cpp ${host}/log_stub.cpp)
if (DSERVER_MESSAGE_TEST_OBJECT_REUSE)
	add_library(dserver_message_test_objects OBJECT ${message_test_sources})
	target_compile_options(dserver_message_test_objects PRIVATE -pthread $<$<COMPILE_LANGUAGE:CXX>:-std=c++17>)
	set(message_test_sources $<TARGET_OBJECTS:dserver_message_test_objects>)
endif()
foreach(topic message_recv message_recv_reuse message_send message_send_stall message_send_drop message_direct_send message_credentials)
	dserver_host_test(${topic} TEMP_DIR SOURCES ${host}/${topic}_test.cpp ${message_test_sources})
endforeach()
unset(message_test_sources)

dserver_host_test(workqueue_inline SOURCES ${host}/workqueue_inline_test.cpp)
dserver_host_test(workqueue_prepared SOURCES ${host}/workqueue_prepared_test.cpp)
set_tests_properties(darlingserver_workqueue_prepared PROPERTIES TIMEOUT 15)

dserver_host_test(abandoned_receives SOURCES ${host}/abandoned_receives_test.c ${gen}/abandoned_receives.inc)
target_include_directories(dserver_abandoned_receives_test PRIVATE ${gen})

dserver_host_test(stack_pool SOURCES ${host}/stack_pool_test.cpp ${root}/src/stack-pool.cpp)
if (DSERVER_ASAN OR DSERVER_UBSAN)
	target_compile_options(dserver_stack_pool_test PRIVATE -fsanitize=${dserver_sanitizers})
	target_link_options(dserver_stack_pool_test PRIVATE -fsanitize=${dserver_sanitizers})
endif()
set_tests_properties(darlingserver_stack_pool PROPERTIES TIMEOUT 20)
dserver_host_test(registry SOURCES ${host}/registry_test.cpp)
target_include_directories(dserver_registry_test BEFORE PRIVATE ${host}/registry-stubs)
target_compile_definitions(dserver_registry_test PRIVATE REGISTRY_BEFORE_PUBLICATION=1)
set_tests_properties(darlingserver_registry PROPERTIES TIMEOUT 20)

dserver_host_test(recorded_stat_projection SOURCES ${host}/recorded_stat_projection_test.cpp)
target_include_directories(dserver_recorded_stat_projection_test PRIVATE ${root}/internal-include ${root}/include ${root}/duct-tape/include)
set_tests_properties(darlingserver_recorded_stat_projection PROPERTIES TIMEOUT 10)

dserver_host_test(credential_transition SOURCES ${host}/credential_transition_test.c)
target_include_directories(dserver_credential_transition_test PRIVATE ${root}/duct-tape/src ${root}/duct-tape/include ${root}/include)
target_compile_options(dserver_credential_transition_test PRIVATE -std=gnu11)

dserver_host_test(task_credentials SOURCES ${host}/task_credentials_test.c ${credential_common})
target_include_directories(dserver_task_credentials_test BEFORE PRIVATE ${host}/credentials-stubs ${root}/duct-tape/include ${root}/include)
target_compile_options(dserver_task_credentials_test PRIVATE -std=gnu11)

add_test(NAME darlingserver_credential_operations COMMAND dserver_task_credentials_test operations)
dserver_host_test(credential_pairs SOURCES ${host}/credential_pairs_test.c ${credential_common})
target_include_directories(dserver_credential_pairs_test BEFORE PRIVATE ${host}/credentials-stubs ${root}/duct-tape/include ${root}/include)
target_compile_options(dserver_credential_pairs_test PRIVATE -std=gnu11)
set_tests_properties(darlingserver_credential_pairs PROPERTIES TIMEOUT 25)
add_test(NAME darlingserver_credential_taint COMMAND dserver_task_credentials_test taint)
add_test(NAME darlingserver_credential_exec_plans COMMAND dserver_task_credentials_test exec-plans)
set_tests_properties(darlingserver_credential_exec_plans PROPERTIES TIMEOUT 20)
add_test(NAME darlingserver_credential_token_readers COMMAND dserver_task_credentials_test readers)
set_tests_properties(darlingserver_credential_token_readers PROPERTIES TIMEOUT 25)

# Exercise both production BSD credential adapters with the real locked snapshot.
add_custom_command(
	OUTPUT ${gen}/proc_credential_readers.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/proc_credential_readers.inc
		${host}/extract-static.sh ${root}/duct-tape/src/task.c proc_getuid proc_getgid
	DEPENDS ${host}/extract-static.sh ${root}/duct-tape/src/task.c
	VERBATIM
)
dserver_host_test(proc_credential_readers SOURCES ${host}/proc_credential_readers_test.c
	${root}/duct-tape/src/task-credentials.c ${gen}/proc_credential_readers.inc)
target_include_directories(dserver_proc_credential_readers_test BEFORE PRIVATE ${host}/credentials-stubs ${root}/duct-tape/include ${root}/include)
target_compile_definitions(dserver_proc_credential_readers_test PRIVATE PROC_CREDENTIAL_READERS_INC="${gen}/proc_credential_readers.inc")
target_compile_options(dserver_proc_credential_readers_test PRIVATE -std=gnu11)
set_tests_properties(darlingserver_proc_credential_readers PROPERTIES TIMEOUT 15)

# Fork reservation foundation: real pipe/SCM_RIGHTS lifetime and coherent capture.
set(fork_common ${root}/src/fork-reservation.cpp ${root}/src/utility.cpp)
if (DSERVER_CREDENTIAL_FORK_TEST_OBJECT_REUSE)
	add_library(dserver_fork_common_objects OBJECT ${fork_common})
	target_compile_options(dserver_fork_common_objects PRIVATE -pthread $<$<COMPILE_LANGUAGE:CXX>:-std=c++17>)
	target_include_directories(dserver_fork_common_objects BEFORE PRIVATE ${host}/fork-stubs ${host}/credentials-stubs ${root}/duct-tape/include)
	set(fork_common $<TARGET_OBJECTS:dserver_fork_common_objects>)
endif()
dserver_host_test(fork_reservation SOURCES ${host}/fork_reservation_test.cpp ${fork_common}
	${root}/src/message.cpp ${host}/log_stub.cpp)
target_include_directories(dserver_fork_reservation_test BEFORE PRIVATE ${host}/fork-stubs ${host}/credentials-stubs ${root}/duct-tape/include)
if(DARLING_TEST_FORK_BIRTH)
	dserver_host_test(native_fork_birth SOURCES ${host}/native_fork_birth_test.cpp ${root}/src/native-fork-birth.cpp)
	target_compile_definitions(dserver_native_fork_birth_test PRIVATE DARLING_TEST_FORK_BIRTH=1)
	target_link_options(dserver_native_fork_birth_test PRIVATE -Wl,--wrap=waitpid)
	set_tests_properties(darlingserver_native_fork_birth PROPERTIES TIMEOUT 45)
endif()
dserver_host_test(ordinary_fork SOURCES ${host}/ordinary_fork_test.cpp)
dserver_host_test(fork_completion SOURCES ${host}/fork_completion_test.cpp ${fork_common})
target_include_directories(dserver_fork_completion_test BEFORE PRIVATE ${host}/fork-stubs ${host}/credentials-stubs ${root}/duct-tape/include)
dserver_host_test(inert_pipe SOURCES ${host}/inert_pipe_test.cpp ${root}/src/utility.cpp)
set_tests_properties(darlingserver_inert_pipe PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
dserver_host_test(fork_snapshot SOURCES ${host}/fork_snapshot_test.cpp ${root}/src/process-fork.cpp
	${root}/duct-tape/src/task-fork-credentials.c ${root}/duct-tape/src/task-credentials.c)
target_include_directories(dserver_fork_snapshot_test BEFORE PRIVATE ${host}/fork-stubs ${host}/credentials-stubs
	${root}/duct-tape/include ${root}/include)
target_compile_options(dserver_fork_snapshot_test PRIVATE $<$<COMPILE_LANGUAGE:C>:-std=gnu11>)
set_tests_properties(darlingserver_fork_reservation darlingserver_fork_completion darlingserver_fork_snapshot PROPERTIES TIMEOUT 20)

# Standalone opt-in; integration enables this token-coherence contract as a required gate.
option(DSERVER_TEST_CREDENTIAL_TOKEN_ACTIVATION "Test required credential-token coherence contract" OFF)
if (DSERVER_TEST_CREDENTIAL_TOKEN_ACTIVATION)
	dserver_host_test(task_credential_tokens SOURCES ${host}/task_credential_tokens_test.c ${credential_common})
	target_include_directories(dserver_task_credential_tokens_test BEFORE PRIVATE ${host}/credentials-stubs ${root}/duct-tape/include ${root}/include)
	target_compile_options(dserver_task_credential_tokens_test PRIVATE -std=gnu11)
endif()

# Actual task creation/attachment routing with host IPC/VM objects and real credentials.
add_custom_command(
	OUTPUT ${gen}/task_construction.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/task-construction-inc.sh ${root} ${gen}/task_construction.inc
	DEPENDS ${host}/task-construction-inc.sh ${root}/duct-tape/src/task.c
	VERBATIM
)
dserver_host_test(task_construction SOURCES ${host}/task_construction_test.c
	${root}/duct-tape/src/task-credentials.c ${gen}/task_construction.inc)
target_include_directories(dserver_task_construction_test BEFORE PRIVATE
	${host}/task-construction-stubs ${host}/credentials-stubs ${root}/duct-tape/include ${root}/include)
target_compile_definitions(dserver_task_construction_test PRIVATE TASK_CONSTRUCTION_INC="${gen}/task_construction.inc")
target_compile_options(dserver_task_construction_test PRIVATE -std=gnu11)
set_tests_properties(darlingserver_task_construction PROPERTIES TIMEOUT 20)

dserver_host_test(logging TEMP_DIR SOURCES ${host}/logging_test.cpp ${root}/src/logging.cpp)
# stand-in server, process and thread headers, ahead of the real ones
target_include_directories(dserver_logging_test BEFORE PRIVATE ${host}/logging-stubs)
set_tests_properties(darlingserver_logging PROPERTIES TIMEOUT 15)

dserver_host_test(system_config SOURCES ${host}/system_config_test.cpp ${root}/src/system-config.cpp ${root}/duct-tape/src/csr.c)
target_include_directories(dserver_system_config_test PRIVATE ${root}/duct-tape/include)
# only the headers the host lacks (sys/csr.h, sys/appleapiopts.h) come from XNU
target_compile_options(dserver_system_config_test PRIVATE -idirafter ${root}/duct-tape/xnu/bsd)

dserver_host_test(platform_identity TEMP_DIR SOURCES ${host}/platform_identity_test.cpp ${root}/src/platform-identity.cpp)
if (NOT OPENSSL_INCLUDE_DIR STREQUAL "/usr/include")
	target_include_directories(dserver_platform_identity_test PRIVATE ${OPENSSL_INCLUDE_DIR})
endif()
target_link_libraries(dserver_platform_identity_test PRIVATE ${OPENSSL_CRYPTO_LIBRARY})

# the IOSurface service's surfaces, holds and descriptors
dserver_host_test(iosurface_registry SOURCES ${host}/iosurface_registry_test.cpp ${root}/src/iosurface.cpp)

# NECP client evaluation against a made-up network
dserver_host_test(necp_evaluator SOURCES ${host}/necp_evaluator_test.cpp ${root}/src/necp-evaluator.cpp)

# root-mode prefix setup helpers; run as an ordinary user in a private directory
dserver_host_test(prefix_setup TEMP_DIR SOURCES ${host}/prefix_setup_test.cpp ${root}/src/prefix-setup.cpp)

# the run mode decision (root, user namespace, no privileges) and the libexec override rule
dserver_host_test(run_mode SOURCES ${host}/run_mode_test.cpp ${root}/src/run-mode.cpp)

# the job that has shared cache translations made; includes the source file
dserver_host_test(translation_job TEMP_DIR SOURCES ${host}/translation_job_test.cpp)
target_include_directories(dserver_translation_job_test PRIVATE ${root}/internal-include)
set_tests_properties(darlingserver_translation_job PROPERTIES TIMEOUT 120)

# tests that compile real functions cut out of a source file

add_custom_command(
	OUTPUT ${gen}/process_memory.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/process_memory.inc
		${host}/extract-static.sh ${root}/src/process.cpp
		DarlingServer::Process::_readOrWriteMemory DarlingServer::Process::readMemory DarlingServer::Process::writeMemory
	DEPENDS ${host}/extract-static.sh ${root}/src/process.cpp ${process_parts}
	VERBATIM
)
dserver_host_test(process_memory SOURCES ${host}/process_memory_test.cpp ${host}/log_stub.cpp ${gen}/process_memory.inc
	${root}/src/retained-image-memory.cpp ${root}/src/utility.cpp)
target_compile_definitions(dserver_process_memory_test PRIVATE PROCESS_MEMORY_INC="${gen}/process_memory.inc")
set_tests_properties(darlingserver_process_memory PROPERTIES TIMEOUT 15)

add_custom_command(
	OUTPUT ${gen}/call.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND python3 ${host}/extract-function.py ${root}/src/call.cpp ${gen}/call.inc
	DEPENDS ${host}/extract-function.py ${root}/src/call.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/arg_parse.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/arg_parse.inc
		${host}/extract-static.sh ${root}/src/darlingserver.cpp parseNumericArgument parseIdArgument dropIdsMatch dropTookEffect
	DEPENDS ${host}/extract-static.sh ${root}/src/darlingserver.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/abandoned_receives.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/abandoned_receives.inc
		${host}/extract-static.sh ${root}/duct-tape/xnu/osfmk/ipc/mach_msg.c
		dtape_abandon_held_receive dtape_map_forget_abandoned_receives dtape_destroy_abandoned_receives
		dtape_hold_receive dtape_take_held_receive
	DEPENDS ${host}/extract-static.sh ${root}/duct-tape/xnu/osfmk/ipc/mach_msg.c
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/process_state.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/process_state.inc
		${host}/extract-static.sh ${root}/src/darlingserver.cpp closeInheritedFds sanitizeProcessState
	DEPENDS ${host}/extract-static.sh ${root}/src/darlingserver.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/prefix_preinit.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/prefix_preinit.inc
		${host}/extract-static.sh ${root}/src/darlingserver.cpp openDirBelowWalk openDirBelow wipeDir darlingPreInit
	DEPENDS ${host}/extract-static.sh ${root}/src/darlingserver.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/guest_core_limit.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/guest_core_limit.inc
		${host}/extract-static.sh ${root}/src/darlingserver.cpp guestCoreLimit
	DEPENDS ${host}/extract-static.sh ${root}/src/darlingserver.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/socket_path_length.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/socket_path_length.inc
		${host}/extract-static.sh ${root}/src/server.cpp DarlingServer::checkSocketPathLength
	DEPENDS ${host}/extract-static.sh ${root}/src/server.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/launchd_handshake.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/launchd_handshake.inc
		${host}/extract-static.sh ${root}/src/darlingserver.cpp sendReadyByte readReadyByte
	DEPENDS ${host}/extract-static.sh ${root}/src/darlingserver.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/overlay_usable.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/overlay_usable.inc
		${host}/extract-static.sh ${root}/src/darlingserver.cpp overlayIsUsable checkImageSource mountOverlayfs showImageDirectoriesInPrefix
	DEPENDS ${host}/extract-static.sh ${root}/src/darlingserver.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/thread_discovery.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/thread_discovery.inc
		${host}/extract-static.sh ${root}/src/thread.cpp findThreadByStackHint
	DEPENDS ${host}/extract-static.sh ${root}/src/thread.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/kernel_sync.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/kernel_sync.inc
		${host}/extract-static.sh ${root}/src/thread.cpp DarlingServer::Thread::kernelSync
	DEPENDS ${host}/extract-static.sh ${root}/src/thread.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/voucher_ledger.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/voucher_ledger.inc
		${host}/extract-static.sh ${root}/duct-tape/src/thread.c bank_swap_thread_bank_ledger thread_replace_voucher thread_set_mach_voucher thread_set_voucher_name
	DEPENDS ${host}/extract-static.sh ${root}/duct-tape/src/thread.c
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/monitor_registration.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/monitor-registration-inc.sh ${root} ${gen}/monitor_registration.inc
	DEPENDS ${host}/monitor-registration-inc.sh ${host}/extract-static.sh ${root}/src/server.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/kqchan_send.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/kqchan-send-inc.sh ${root} ${gen}/kqchan_send.inc
	DEPENDS ${host}/kqchan-send-inc.sh ${host}/extract-static.sh ${root}/src/kqchan.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/process_ctor.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/process-ctor-inc.sh ${root} ${gen}/process_ctor.inc
	DEPENDS ${host}/process-ctor-inc.sh ${root}/src/process.cpp ${process_parts}
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/thread_registration.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/thread-registration-inc.sh ${root} ${gen}/thread_registration.inc
	DEPENDS ${host}/thread-registration-inc.sh ${root}/src/thread.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/process_credentials.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/process_credentials.inc
		${host}/extract-static.sh ${root}/src/process.cpp DarlingServer::Process::credentials
	DEPENDS ${host}/extract-static.sh ${root}/src/process.cpp ${process_parts}
	VERBATIM
)
dserver_host_test(process_credentials SOURCES ${host}/process_credentials_test.cpp
	${root}/duct-tape/src/task-credentials.c ${gen}/process_credentials.inc ${gen}/uidgid_call.inc
	${gen}/credential_taint_call.inc ${gen}/guest_uid.inc ${gen}/process_groups.inc ${gen}/groups_call.inc)
target_include_directories(dserver_process_credentials_test BEFORE PRIVATE
	${gen}/rpc/include ${host}/credentials-stubs ${root}/duct-tape/include ${root}/include)
target_compile_definitions(dserver_process_credentials_test PRIVATE
	PROCESS_CREDENTIALS_INC="${gen}/process_credentials.inc" UIDGID_CALL_INC="${gen}/uidgid_call.inc"
	CREDENTIAL_TAINT_CALL_INC="${gen}/credential_taint_call.inc"
	PROCESS_GROUPS_INC="${gen}/process_groups.inc" GROUPS_CALL_INC="${gen}/groups_call.inc"
	GUEST_UID_INC="${gen}/guest_uid.inc")
add_custom_command(
	OUTPUT ${gen}/guest_uid.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/guest_uid.inc
		${host}/extract-static.sh ${root}/src/process.cpp DarlingServer::Process::guestUID
	DEPENDS ${host}/extract-static.sh ${root}/src/process.cpp ${process_parts}
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/process_groups.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/process_groups.inc
		${host}/extract-static.sh ${root}/src/process.cpp DarlingServer::Process::groups DarlingServer::Process::setGroups
	DEPENDS ${host}/extract-static.sh ${root}/src/process.cpp ${process_parts}
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/groups_call.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/groups_call.inc
		${host}/extract-static.sh ${root}/src/call.cpp DarlingServer::Call::Groups::processCall
	DEPENDS ${host}/extract-static.sh ${root}/src/call.cpp
	VERBATIM
)
add_test(NAME darlingserver_supplementary_groups COMMAND dserver_process_credentials_test groups)
set_tests_properties(darlingserver_supplementary_groups PROPERTIES
	TIMEOUT 25 FAIL_REGULAR_EXPRESSION "FAIL")
add_custom_command(
	OUTPUT ${gen}/credential_taint_call.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/credential_taint_call.inc
		${host}/extract-static.sh ${root}/src/call.cpp DarlingServer::Call::CredentialTaint::processCall
	DEPENDS ${host}/extract-static.sh ${root}/src/call.cpp
	VERBATIM
)
add_test(NAME darlingserver_credential_taint_query COMMAND dserver_process_credentials_test taint)
add_test(NAME darlingserver_guest_uid COMMAND dserver_process_credentials_test uid)
set_tests_properties(darlingserver_process_credentials darlingserver_credential_taint_query darlingserver_guest_uid PROPERTIES TIMEOUT 25)
add_custom_command(
	OUTPUT ${gen}/identity_readers.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/identity-readers-inc.sh ${root} ${gen}/identity_readers.inc
	DEPENDS ${host}/identity-readers-inc.sh ${host}/extract-static.sh
		${root}/src/call.cpp ${root}/src/server.cpp ${root}/src/code-signing.cpp
	VERBATIM
)
dserver_host_test(identity_readers SOURCES ${host}/identity_readers_test.cpp
	${root}/duct-tape/src/csr.c ${gen}/identity_readers.inc)
target_include_directories(dserver_identity_readers_test PRIVATE
	${root}/internal-include ${root}/include ${root}/duct-tape/include)
target_compile_options(dserver_identity_readers_test PRIVATE
	-idirafter${root}/duct-tape/xnu/osfmk -idirafter${root}/duct-tape/xnu/bsd)
target_compile_definitions(dserver_identity_readers_test PRIVATE IDENTITY_READERS_INC="${gen}/identity_readers.inc")
add_custom_command(
	OUTPUT ${gen}/uidgid_call.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/uidgid_call.inc
		${host}/extract-static.sh ${root}/src/call.cpp DarlingServer::Call::Uidgid::processCall
	DEPENDS ${host}/extract-static.sh ${root}/src/call.cpp
	VERBATIM
)
add_test(NAME darlingserver_legacy_uidgid COMMAND dserver_process_credentials_test legacy)
set_tests_properties(darlingserver_process_credentials darlingserver_legacy_uidgid PROPERTIES TIMEOUT 25)
add_custom_command(
	OUTPUT ${gen}/mach_sq_attach.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/mach_sq_attach.inc
		${host}/extract-static.sh ${root}/src/call.cpp DarlingServer::Call::MachSqAttach::processCall
	DEPENDS ${host}/extract-static.sh ${root}/src/call.cpp
	VERBATIM
)
dserver_host_test(mach_sq_attach SOURCES ${host}/mach_sq_attach_test.cpp ${gen}/mach_sq_attach.inc)
target_include_directories(dserver_mach_sq_attach_test PRIVATE ${root}/include)
target_compile_definitions(dserver_mach_sq_attach_test PRIVATE MACH_SQ_ATTACH_INC="${gen}/mach_sq_attach.inc")
add_custom_command(
	OUTPUT ${gen}/vchroot/process.inc ${gen}/vchroot/call.inc ${gen}/vchroot/destructor.inc ${gen}/vchroot/include/darlingserver/rpc.h
	COMMAND sh ${host}/vchroot-inc.sh ${root} ${gen}/vchroot
	DEPENDS ${host}/vchroot-inc.sh ${host}/extract-static.sh ${root}/src/process.cpp ${process_parts} ${root}/src/call.cpp
		${root}/scripts/generate-rpc-wrappers.py
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/microthread.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/microthread-inc.sh ${root} ${gen}/microthread.inc
	DEPENDS ${host}/microthread-inc.sh ${host}/extract-static.sh ${root}/src/thread.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/ordinary_lifetime.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/ordinary-lifetime-inc.sh ${root} ${gen}/ordinary_lifetime.inc
	DEPENDS ${host}/ordinary-lifetime-inc.sh ${root}/src/process.cpp ${process_parts} ${root}/src/thread.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/ordinary_lifetime_scheduler.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/ordinary-lifetime-scheduler-inc.sh ${root} ${gen}/ordinary_lifetime_scheduler.inc
	DEPENDS ${host}/ordinary-lifetime-scheduler-inc.sh ${host}/microthread-inc.sh ${host}/extract-static.sh ${root}/src/thread.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/kernel_cleanup.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/kernel-cleanup-inc.sh ${root} ${gen}/kernel_cleanup.inc
	DEPENDS ${host}/kernel-cleanup-inc.sh ${host}/microthread-inc.sh ${host}/extract-static.sh
		${root}/src/thread.cpp ${root}/src/server.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/impersonation_admission.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/impersonation-admission-inc.sh ${root} ${gen}/impersonation_admission.inc
	DEPENDS ${host}/impersonation-admission-inc.sh ${host}/ordinary-lifetime-scheduler-inc.sh
		${host}/microthread-inc.sh ${host}/extract-static.sh ${root}/src/thread.cpp ${root}/src/server.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/machport_admission.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/machport-admission-inc.sh ${root} ${gen}/machport_admission.inc
	DEPENDS ${host}/machport-admission-inc.sh ${host}/extract-static.sh ${root}/src/kqchan.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/kernel_async.inc ${gen}/kernel_async.inc.sync
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/kernel-async-inc.sh ${root} ${gen}/kernel_async.inc
	DEPENDS ${host}/kernel-async-inc.sh ${host}/kernel-cleanup-inc.sh ${host}/microthread-inc.sh ${host}/extract-static.sh
		${root}/src/thread.cpp ${root}/src/server.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/thread_death.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "sh \"$0\" \"$1\" \"$2\" && sh \"$3\" \"$1/src/thread.cpp\" DarlingServer::Thread::resume DarlingServer::Thread::notifyDead DarlingServer::Thread::_scheduleRelease DarlingServer::Thread::_releasePrimaryResources >> \"$2\""
		${host}/microthread-inc.sh ${root} ${gen}/thread_death.inc ${host}/extract-static.sh
	DEPENDS ${host}/microthread-inc.sh ${host}/extract-static.sh ${root}/src/thread.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/blocking_offload.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/blocking-offload-inc.sh ${root} ${gen}/blocking_offload.inc
	DEPENDS ${host}/blocking-offload-inc.sh ${host}/microthread-inc.sh ${host}/extract-static.sh ${root}/src/thread.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/process_maps.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/process_maps.inc
		${host}/extract-static.sh ${root}/src/process.cpp parseMapsLine procmapQuery procmapProtection
	DEPENDS ${host}/extract-static.sh ${root}/src/process.cpp ${process_parts}
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/region_lookup.inc ${gen}/region_consts.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/region_lookup.inc
		${host}/extract-static.sh ${root}/src/process.cpp DarlingServer::Process::_selectBlockingImageWork
		DarlingServer::Process::_blockingImageWorkCurrentLocked DarlingServer::Process::_queryRegion
		DarlingServer::Process::memoryRegionInfo DarlingServer::Process::getNextRegion
		DarlingServer::Process::_scanSmaps DarlingServer::Process::regionResidency DarlingServer::Process::changeProtection
	COMMAND sh -c "grep '^static constexpr uintptr_t procmapGateAreaLowest' \"$1\" > \"$0\""
		${gen}/region_consts.inc ${root}/src/process.cpp
	DEPENDS ${host}/extract-static.sh ${root}/src/process.cpp ${process_parts}
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/pthread_cancel_defs.inc ${gen}/pthread_cancel_fns.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND ${host}/pthread-cancel-inc.sh ${root} ${gen}/pthread_cancel_defs.inc ${gen}/pthread_cancel_fns.inc
	DEPENDS ${host}/pthread-cancel-inc.sh ${root}/duct-tape/src/psynch.c ${root}/duct-tape/src/thread.c
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/exception_codes.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND ${host}/exception-codes-inc.sh ${root} ${gen}/exception_codes.inc ${CMAKE_SYSTEM_PROCESSOR}
	DEPENDS ${host}/exception-codes-inc.sh ${root}/duct-tape/src/thread.c
	VERBATIM
)
# the generated client code, built against socket-backed hooks (tests/host/rpc_hooks.h)
add_custom_command(
	OUTPUT
		${gen}/rpc/include/darlingserver/rpc.h
		${gen}/rpc/internal-include/darlingserver/rpc.internal.h
		${gen}/rpc/src/rpc.c
	COMMAND
		${root}/scripts/generate-rpc-wrappers.py
		${gen}/rpc/include/darlingserver/rpc.h
		${gen}/rpc/internal-include/darlingserver/rpc.internal.h
		${gen}/rpc/src/rpc.c
		\"rpc_hooks.h\"
	DEPENDS ${root}/scripts/generate-rpc-wrappers.py
	VERBATIM
)
# one target per generated file, so that the tests sharing it do not generate it concurrently
add_custom_target(dserver_test_call_inc DEPENDS ${gen}/call.inc)
add_custom_target(dserver_test_rpc DEPENDS ${gen}/rpc/include/darlingserver/rpc.h
	${gen}/rpc/internal-include/darlingserver/rpc.internal.h ${gen}/rpc/src/rpc.c)
add_dependencies(dserver_process_credentials_test dserver_test_rpc)

set(call_utility ${root}/src/utility.cpp)
if (DSERVER_CREDENTIAL_FORK_TEST_OBJECT_REUSE)
	add_library(dserver_call_utility_object OBJECT ${call_utility})
	target_compile_options(dserver_call_utility_object PRIVATE -pthread $<$<COMPILE_LANGUAGE:CXX>:-std=c++17>)
	target_include_directories(dserver_call_utility_object PRIVATE ${host})
	target_compile_definitions(dserver_call_utility_object PRIVATE CALL_FROM_MESSAGE_INC="${gen}/call.inc")
	add_dependencies(dserver_call_utility_object dserver_test_call_inc)
	set(call_utility $<TARGET_OBJECTS:dserver_call_utility_object>)
endif()
foreach(topic call_peer_uid call_pid_order call_push_reply_pipe call_thread_owner call_fork_checkin call_sigprocess_legacy call_refused_pending call_body_validation)
	# Those two callers have additional compile definitions; keep their
	# utility translation units independent with their original flags.
	set(topic_utility ${call_utility})
	if(topic STREQUAL "call_thread_owner" OR topic STREQUAL "call_fork_checkin")
		set(topic_utility ${root}/src/utility.cpp)
	endif()
	dserver_host_test(${topic} SOURCES ${host}/${topic}_test.cpp ${topic_utility})
	target_include_directories(dserver_${topic}_test PRIVATE ${host})
	target_compile_definitions(dserver_${topic}_test PRIVATE CALL_FROM_MESSAGE_INC="${gen}/call.inc")
	add_dependencies(dserver_${topic}_test dserver_test_call_inc)
endforeach()
target_compile_definitions(dserver_call_thread_owner_test PRIVATE CALL_THREAD_PENDING=1)
# Match run-host.sh for the selected fork check-in fixture only.
target_compile_definitions(dserver_call_fork_checkin_test PRIVATE DARLING_TEST_FORK_BIRTH=1)

dserver_host_test(arg_parse SOURCES ${host}/arg_parse_test.cpp ${gen}/arg_parse.inc)
target_compile_definitions(dserver_arg_parse_test PRIVATE ARG_PARSE_INC="${gen}/arg_parse.inc")

dserver_host_test(process_fork_architecture SOURCES ${host}/process_fork_architecture_test.cpp ${gen}/process_ctor.inc ${root}/src/utility.cpp)
target_compile_definitions(dserver_process_fork_architecture_test PRIVATE PROCESS_CTOR_INC="${gen}/process_ctor.inc" PROCESS_OWNS_LIFETIME_FD=1 PROCESS_TWO_PHASE=1)

add_custom_command(
	OUTPUT ${gen}/process_memory.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/process_memory.inc
		${host}/extract-static.sh ${root}/src/process.cpp DarlingServer::Process::_readOrWriteMemory DarlingServer::Process::readMemory DarlingServer::Process::writeMemory
	DEPENDS ${host}/extract-static.sh ${root}/src/process.cpp ${process_parts}
	VERBATIM
)
dserver_host_test(process_memory_transfer SOURCES ${host}/process_memory_transfer_test.cpp ${gen}/process_memory.inc
	${root}/src/retained-image-memory.cpp ${root}/src/utility.cpp)
target_compile_definitions(dserver_process_memory_transfer_test PRIVATE PROCESS_MEMORY_INC="${gen}/process_memory.inc")

dserver_host_test(vchroot TEMP_DIR SOURCES ${host}/vchroot_test.cpp ${gen}/vchroot/process.inc ${gen}/vchroot/call.inc
	${gen}/vchroot/destructor.inc ${gen}/vchroot/include/darlingserver/rpc.h)
target_include_directories(dserver_vchroot_test BEFORE PRIVATE ${gen}/vchroot/include)
target_compile_definitions(dserver_vchroot_test PRIVATE VCHROOT_PROCESS_INC="${gen}/vchroot/process.inc"
	VCHROOT_CALL_INC="${gen}/vchroot/call.inc" VCHROOT_DESTRUCTOR_INC="${gen}/vchroot/destructor.inc"
	VCHROOT_UTILITY_SOURCE="${root}/src/utility.cpp")
if (DSERVER_ASAN OR DSERVER_UBSAN)
	target_compile_options(dserver_vchroot_test PRIVATE -fsanitize=${dserver_sanitizers} -fno-sanitize-recover=undefined)
	target_link_options(dserver_vchroot_test PRIVATE -fsanitize=${dserver_sanitizers})
endif()
set_tests_properties(darlingserver_vchroot PROPERTIES TIMEOUT 25 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

dserver_host_test(process_state TEMP_DIR SOURCES ${host}/process_state_test.cpp ${gen}/process_state.inc)
target_compile_definitions(dserver_process_state_test PRIVATE PROCESS_STATE_INC="${gen}/process_state.inc")

add_custom_target(dserver_prefix_preinit_inc DEPENDS ${gen}/prefix_preinit.inc)
dserver_host_test(prefix_preinit TEMP_DIR SOURCES ${host}/prefix_preinit_test.cpp ${gen}/prefix_preinit.inc)
target_compile_definitions(dserver_prefix_preinit_test PRIVATE PREFIX_PREINIT_INC="${gen}/prefix_preinit.inc")
add_dependencies(dserver_prefix_preinit_test dserver_prefix_preinit_inc)
add_test(NAME darlingserver_prefix_preinit_mounts
	COMMAND ${host}/with-temp-dir.sh $<TARGET_FILE:dserver_prefix_preinit_test> mounts)
# 77 without unprivileged user namespaces
set_tests_properties(darlingserver_prefix_preinit_mounts PROPERTIES SKIP_RETURN_CODE 77)
# the same cut without SYS_openat2, so every open runs through the openat walk (no mounts run: it does not refuse them)
dserver_host_test(prefix_preinit_walk TEMP_DIR SOURCES ${host}/prefix_preinit_test.cpp ${gen}/prefix_preinit.inc)
target_compile_definitions(dserver_prefix_preinit_walk_test PRIVATE PREFIX_PREINIT_INC="${gen}/prefix_preinit.inc" PREFIX_PREINIT_NO_OPENAT2)
add_dependencies(dserver_prefix_preinit_walk_test dserver_prefix_preinit_inc)

dserver_host_test(launchd_handshake SOURCES ${host}/launchd_handshake_test.cpp ${gen}/launchd_handshake.inc)
target_compile_definitions(dserver_launchd_handshake_test PRIVATE LAUNCHD_HANDSHAKE_INC="${gen}/launchd_handshake.inc")

dserver_host_test(overlay_usable TEMP_DIR SOURCES ${host}/overlay_usable_test.cpp ${gen}/overlay_usable.inc
	${root}/src/prefix-setup.cpp ${root}/src/startup-directories.cpp ${root}/src/filesystem-object.cpp ${root}/src/utility.cpp)
target_compile_definitions(dserver_overlay_usable_test PRIVATE OVERLAY_USABLE_INC="${gen}/overlay_usable.inc")
dserver_host_test(guest_core_limit SOURCES ${host}/guest_core_limit_test.cpp ${gen}/guest_core_limit.inc)
target_compile_definitions(dserver_guest_core_limit_test PRIVATE GUEST_CORE_LIMIT_INC="${gen}/guest_core_limit.inc")
dserver_host_test(socket_path_length TEMP_DIR SOURCES ${host}/socket_path_length_test.cpp ${gen}/socket_path_length.inc)
target_compile_definitions(dserver_socket_path_length_test PRIVATE SOCKET_PATH_LENGTH_INC="${gen}/socket_path_length.inc")

dserver_host_test(thread_discovery SOURCES ${host}/thread_discovery_test.cpp ${gen}/thread_discovery.inc)
target_compile_definitions(dserver_thread_discovery_test PRIVATE THREAD_DISCOVERY_INC="${gen}/thread_discovery.inc")

dserver_host_test(thread_registration SOURCES ${host}/thread_registration_test.cpp ${gen}/thread_registration.inc)
target_include_directories(dserver_thread_registration_test BEFORE PRIVATE ${host}/registry-stubs)
target_compile_definitions(dserver_thread_registration_test PRIVATE THREAD_REGISTRATION_INC="${gen}/thread_registration.inc" THREAD_TWO_PHASE=1)
set_tests_properties(darlingserver_thread_registration PROPERTIES TIMEOUT 25)
dserver_host_test(ordinary_lifetime SOURCES ${host}/ordinary_lifetime_test.cpp ${gen}/ordinary_lifetime.inc
	${root}/src/message.cpp ${host}/log_stub.cpp)
target_include_directories(dserver_ordinary_lifetime_test BEFORE PRIVATE ${host}/registry-stubs)
target_compile_definitions(dserver_ordinary_lifetime_test PRIVATE ORDINARY_LIFETIME_INC="${gen}/ordinary_lifetime.inc")
set_tests_properties(darlingserver_ordinary_lifetime PROPERTIES TIMEOUT 45)
dserver_host_test(ordinary_lifetime_scheduler SOURCES ${host}/ordinary_lifetime_scheduler_test.cpp
	${gen}/ordinary_lifetime_scheduler.inc ${root}/../../libsimple/src/lock.c)
target_include_directories(dserver_ordinary_lifetime_scheduler_test PRIVATE ${root}/../../libsimple/include)
target_compile_options(dserver_ordinary_lifetime_scheduler_test PRIVATE -O2)
target_compile_definitions(dserver_ordinary_lifetime_scheduler_test PRIVATE
	ORDINARY_LIFETIME_SCHEDULER_INC="${gen}/ordinary_lifetime_scheduler.inc" LIBSIMPLE_LINUX=1 IMPERSONATION_SCOPED=1)
set_tests_properties(darlingserver_ordinary_lifetime_scheduler PROPERTIES TIMEOUT 35)

dserver_host_test(impersonation_admission SOURCES ${host}/impersonation_admission_test.cpp
	${gen}/impersonation_admission.inc ${root}/../../libsimple/src/lock.c)
target_include_directories(dserver_impersonation_admission_test PRIVATE ${root}/../../libsimple/include)
target_compile_options(dserver_impersonation_admission_test PRIVATE -O2)
target_compile_definitions(dserver_impersonation_admission_test PRIVATE
	IMPERSONATION_ADMISSION_INC="${gen}/impersonation_admission.inc" LIBSIMPLE_LINUX=1 IMPERSONATION_SCOPED=1)
set_tests_properties(darlingserver_impersonation_admission PROPERTIES TIMEOUT 95)
dserver_host_test(machport_admission SOURCES ${host}/machport_admission_test.cpp ${gen}/machport_admission.inc)
target_include_directories(dserver_machport_admission_test PRIVATE ${root}/include)
target_compile_definitions(dserver_machport_admission_test PRIVATE
	MACHPORT_ADMISSION_INC="${gen}/machport_admission.inc" IMPERSONATION_SCOPED=1)
set_tests_properties(darlingserver_machport_admission PROPERTIES TIMEOUT 20)
add_custom_command(
	OUTPUT ${gen}/thread_id_lookup.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "grep '^#define THREAD_ID_PROBE_WINDOW ' \"$1\" > \"$0\" && \"$2\" \"$1\" readInnermostNSpid probeThreadByNSID scanThreadByNSID >> \"$0\""
		${gen}/thread_id_lookup.inc ${root}/src/thread.cpp ${host}/extract-static.sh
	DEPENDS ${host}/extract-static.sh ${root}/src/thread.cpp
	VERBATIM
)
dserver_host_test(thread_id_lookup SOURCES ${host}/thread_id_lookup_test.cpp ${gen}/thread_id_lookup.inc)
target_compile_definitions(dserver_thread_id_lookup_test PRIVATE THREAD_ID_LOOKUP_INC="${gen}/thread_id_lookup.inc")
set_tests_properties(darlingserver_thread_id_lookup PROPERTIES TIMEOUT 20)

dserver_host_test(kernel_sync SOURCES ${host}/kernel_sync_test.cpp ${gen}/kernel_sync.inc)
target_compile_definitions(dserver_kernel_sync_test PRIVATE KERNEL_SYNC_INC="${gen}/kernel_sync.inc")
set_tests_properties(darlingserver_kernel_sync PROPERTIES TIMEOUT 10)

dserver_host_test(voucher_ledger SOURCES ${host}/voucher_ledger_test.cpp ${gen}/voucher_ledger.inc)
target_include_directories(dserver_voucher_ledger_test PRIVATE ${gen})

# two tests include it: without a target of its own, a parallel make runs its rule for both at the same time
add_custom_target(dserver_monitor_registration_inc DEPENDS ${gen}/monitor_registration.inc)
dserver_host_test(monitor_registration SOURCES ${host}/monitor_registration_test.cpp ${gen}/monitor_registration.inc ${root}/src/utility.cpp)
add_dependencies(dserver_monitor_registration_test dserver_monitor_registration_inc)
target_compile_definitions(dserver_monitor_registration_test PRIVATE MONITOR_REGISTRATION_INC="${gen}/monitor_registration.inc")
if (DSERVER_ASAN OR DSERVER_UBSAN)
	target_compile_options(dserver_monitor_registration_test PRIVATE -fsanitize=${dserver_sanitizers} -fno-sanitize-recover=undefined)
	target_link_options(dserver_monitor_registration_test PRIVATE -fsanitize=${dserver_sanitizers})
endif()
set_tests_properties(darlingserver_monitor_registration PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

dserver_host_test(microthread_migration SOURCES ${host}/microthread_migration_test.cpp ${gen}/microthread.inc)
target_compile_options(dserver_microthread_migration_test PRIVATE -O2)
target_compile_definitions(dserver_microthread_migration_test PRIVATE MICROTHREAD_INC="${gen}/microthread.inc")

dserver_host_test(kernel_cleanup SOURCES ${host}/kernel_cleanup_test.cpp ${gen}/kernel_cleanup.inc ${root}/../../libsimple/src/lock.c)
target_include_directories(dserver_kernel_cleanup_test PRIVATE ${root}/../../libsimple/include)
target_compile_options(dserver_kernel_cleanup_test PRIVATE -O2)
target_compile_definitions(dserver_kernel_cleanup_test PRIVATE KERNEL_CLEANUP_INC="${gen}/kernel_cleanup.inc" LIBSIMPLE_LINUX=1)
set_tests_properties(darlingserver_kernel_cleanup PROPERTIES TIMEOUT 35)
dserver_host_test(kernel_async SOURCES ${host}/kernel_async_test.cpp ${host}/kernel_sync_lifetime_control.cpp
	${gen}/kernel_async.inc ${gen}/kernel_async.inc.sync ${root}/../../libsimple/src/lock.c)
target_include_directories(dserver_kernel_async_test PRIVATE ${root}/../../libsimple/include)
target_compile_options(dserver_kernel_async_test PRIVATE -O2)
target_compile_definitions(dserver_kernel_async_test PRIVATE KERNEL_ASYNC_INC="${gen}/kernel_async.inc"
	KERNEL_SYNC_INC="${gen}/kernel_async.inc.sync" KERNEL_ASYNC_PREPARED=1 LIBSIMPLE_LINUX=1)
set_tests_properties(darlingserver_kernel_async PROPERTIES TIMEOUT 95)

dserver_host_test(blocking_offload SOURCES ${host}/blocking_offload_test.cpp ${gen}/blocking_offload.inc)
target_compile_options(dserver_blocking_offload_test PRIVATE -O2)
target_compile_definitions(dserver_blocking_offload_test PRIVATE MICROTHREAD_INC="${gen}/blocking_offload.inc")

dserver_host_test(thread_death SOURCES ${host}/thread_death_test.cpp ${gen}/thread_death.inc)
target_compile_options(dserver_thread_death_test PRIVATE -O2)
target_compile_definitions(dserver_thread_death_test PRIVATE MICROTHREAD_INC="${gen}/thread_death.inc")

dserver_host_test(process_maps SOURCES ${host}/process_maps_test.cpp ${gen}/process_maps.inc)
target_include_directories(dserver_process_maps_test PRIVATE ${root}/src)
dserver_host_test(process_region_lookup SOURCES ${host}/process_region_lookup_test.cpp
	${gen}/process_maps.inc ${gen}/region_lookup.inc ${gen}/region_consts.inc)
target_include_directories(dserver_process_region_lookup_test PRIVATE ${root}/src)
target_compile_definitions(dserver_process_region_lookup_test PRIVATE PROCESS_MAPS_INC="${gen}/process_maps.inc"
	REGION_LOOKUP_INC="${gen}/region_lookup.inc" REGION_CONSTS_INC="${gen}/region_consts.inc")
set_tests_properties(darlingserver_process_region_lookup PROPERTIES TIMEOUT 50 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
# a kqchan's outbox is retried on a timer after ENOBUFS or ENOMEM
dserver_host_test(kqchan_send_stall SOURCES ${host}/kqchan_send_stall_test.cpp ${gen}/monitor_registration.inc ${gen}/kqchan_send.inc
	${root}/src/message.cpp ${root}/src/utility.cpp ${host}/log_stub.cpp)
add_dependencies(dserver_kqchan_send_stall_test dserver_monitor_registration_inc)
target_include_directories(dserver_kqchan_send_stall_test BEFORE PRIVATE ${host}/kqchan-stubs)
target_compile_definitions(dserver_kqchan_send_stall_test PRIVATE
	MONITOR_REGISTRATION_INC="${gen}/monitor_registration.inc"
	KQCHAN_SEND_INC="${gen}/kqchan_send.inc"
)
set_tests_properties(darlingserver_kqchan_send_stall PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL")

target_compile_definitions(dserver_process_maps_test PRIVATE PROCESS_MAPS_INC="${gen}/process_maps.inc")

dserver_host_test(pthread_cancel SOURCES ${host}/pthread_cancel_test.c ${gen}/pthread_cancel_defs.inc ${gen}/pthread_cancel_fns.inc)
target_compile_options(dserver_pthread_cancel_test PRIVATE -std=gnu11)
target_compile_definitions(dserver_pthread_cancel_test PRIVATE
	PTHREAD_CANCEL_DEFS_INC="${gen}/pthread_cancel_defs.inc"
	PTHREAD_CANCEL_FNS_INC="${gen}/pthread_cancel_fns.inc"
)

dserver_host_test(exception_codes SOURCES ${host}/exception_codes_test.c ${gen}/exception_codes.inc ${root}/duct-tape/src/arm64-step.c)
target_compile_options(dserver_exception_codes_test PRIVATE -std=gnu11)
target_compile_definitions(dserver_exception_codes_test PRIVATE EXCEPTION_CODES_INC="${gen}/exception_codes.inc")
target_include_directories(dserver_exception_codes_test PRIVATE ${root}/duct-tape/include ${root}/duct-tape/internal-include)

# the A64 successor-PC decoder used to single-step arm64 threads
dserver_host_test(arm64_step SOURCES ${host}/arm64_step_test.c ${root}/duct-tape/src/arm64-step.c)
target_compile_options(dserver_arm64_step_test PRIVATE -std=gnu11)
target_include_directories(dserver_arm64_step_test PRIVATE ${root}/duct-tape/internal-include)

# the perf events behind the x86 debug registers
dserver_host_test(hw_breakpoints SOURCES ${host}/hw_breakpoints_test.cpp ${root}/src/hw-breakpoints.cpp)
target_include_directories(dserver_hw_breakpoints_test PRIVATE ${root}/duct-tape/include)
set_tests_properties(darlingserver_hw_breakpoints PROPERTIES TIMEOUT 20)

dserver_host_test(rpc_reply_fd SOURCES ${host}/rpc_reply_fd_test.c)
# rpc.c is included by the test rather than compiled on its own
add_dependencies(dserver_rpc_reply_fd_test dserver_test_rpc)
target_include_directories(dserver_rpc_reply_fd_test BEFORE PRIVATE ${gen}/rpc/include ${gen}/rpc/internal-include ${host})
target_compile_options(dserver_rpc_reply_fd_test PRIVATE -std=gnu11 -w -Werror=int-conversion)
target_compile_definitions(dserver_rpc_reply_fd_test PRIVATE RPC_GENERATED_SOURCE="${gen}/rpc/src/rpc.c")
set_tests_properties(darlingserver_rpc_reply_fd PROPERTIES TIMEOUT 20)

# Pinned native objects and kernel-observed mount domains; no guest ownership activation.
dserver_host_test(filesystem_object TEMP_DIR SOURCES ${host}/filesystem_object_test.cpp
	${root}/src/filesystem-object.cpp ${root}/src/utility.cpp)
set_tests_properties(darlingserver_filesystem_object PROPERTIES TIMEOUT 20)
add_test(NAME darlingserver_filesystem_capabilities
	COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run-filesystem-capabilities.sh" "${CMAKE_CXX_COMPILER}")
set_tests_properties(darlingserver_filesystem_capabilities PROPERTIES TIMEOUT 30)

# Development-only retained native objects, explicit records and bounded
# namespace operations. These do not activate guest filesystem authority.
# Reuse only identical host filesystem-test source objects. The test-specific
# source-inclusion fixtures retain their original object/link boundaries.
option(DSERVER_FILESYSTEM_TEST_OBJECT_REUSE "Share identical native filesystem-test objects" ON)
function(dserver_filesystem_test_source variable source)
	if (DSERVER_FILESYSTEM_TEST_OBJECT_REUSE)
		add_library(dserver_${variable}_object OBJECT "${source}")
		target_compile_options(dserver_${variable}_object PRIVATE -pthread -Wall -Wextra -Werror $<$<COMPILE_LANGUAGE:CXX>:-std=c++17>)
		if (NOT OPENSSL_INCLUDE_DIR STREQUAL "/usr/include")
			target_include_directories(dserver_${variable}_object PRIVATE ${OPENSSL_INCLUDE_DIR})
		endif()
		set(${variable} $<TARGET_OBJECTS:dserver_${variable}_object> PARENT_SCOPE)
	else()
		set(${variable} "${source}" PARENT_SCOPE)
	endif()
endfunction()
dserver_filesystem_test_source(fs_records ${root}/src/filesystem-records.cpp)
dserver_filesystem_test_source(fs_utility ${root}/src/utility.cpp)
dserver_filesystem_test_source(fs_object ${root}/src/filesystem-object.cpp)
dserver_filesystem_test_source(fs_authority ${root}/src/filesystem-authority.cpp)
dserver_filesystem_test_source(fs_resolver ${root}/src/filesystem-path-resolver.cpp)
dserver_filesystem_test_source(fs_context ${root}/src/filesystem-path-context.cpp)
dserver_filesystem_test_source(fs_readable ${root}/src/readable-object.cpp)
dserver_host_test(filesystem_records TEMP_DIR SOURCES ${host}/filesystem_records_test.cpp
	${fs_records} ${fs_utility})
# The accounting control includes the actual authority implementation body.
dserver_host_test(filesystem_account SOURCES ${host}/filesystem_account_test.cpp
	${fs_object} ${fs_records} ${fs_utility})
foreach(topic filesystem_authority filesystem_path_bound)
	dserver_host_test(${topic} TEMP_DIR SOURCES ${host}/${topic}_test.cpp
		${fs_authority} ${fs_object} ${fs_records} ${fs_utility})
endforeach()
foreach(topic filesystem_path_context filesystem_mount)
	dserver_host_test(${topic} TEMP_DIR SOURCES ${host}/${topic}_test.cpp
		${fs_resolver} ${fs_context}
		${fs_authority} ${fs_object} ${fs_records} ${fs_utility})
endforeach()
# The resolver control includes its actual source once for language-only boundaries.
dserver_host_test(filesystem_path_resolver TEMP_DIR SOURCES ${host}/filesystem_path_resolver_test.cpp
	${fs_context} ${fs_authority} ${fs_object}
	${fs_records} ${fs_utility})
# Explicit native identity domains; successful captures always use the real ABI.
dserver_host_test(filesystem_identity_profile TEMP_DIR SOURCES ${host}/filesystem_identity_profile_test.cpp
	${fs_resolver} ${fs_context}
	${fs_authority} ${fs_object} ${fs_records} ${fs_utility})
target_link_options(dserver_filesystem_identity_profile_test PRIVATE -Wl,--wrap=name_to_handle_at)
dserver_host_test(filesystem_path_mutations TEMP_DIR SOURCES ${host}/filesystem_path_mutation_test.cpp
	${fs_resolver} ${fs_context}
	${fs_authority} ${fs_object} ${fs_records} ${fs_utility})
foreach(topic filesystem_account filesystem_authority filesystem_path_bound filesystem_path_context
	filesystem_path_resolver filesystem_identity_profile filesystem_path_mutations filesystem_mount)
	target_sources(dserver_${topic}_test PRIVATE ${fs_readable})
endforeach()
foreach(topic filesystem_records filesystem_account filesystem_authority filesystem_path_bound
	filesystem_path_context filesystem_path_resolver filesystem_identity_profile filesystem_path_mutations filesystem_mount)
	target_compile_options(dserver_${topic}_test PRIVATE -Wall -Wextra -Werror)
	if (NOT OPENSSL_INCLUDE_DIR STREQUAL "/usr/include")
		target_include_directories(dserver_${topic}_test PRIVATE ${OPENSSL_INCLUDE_DIR})
	endif()
	target_link_libraries(dserver_${topic}_test PRIVATE ${OPENSSL_CRYPTO_LIBRARY} ${LIBMOUNT_LIBRARY})
	set_tests_properties(darlingserver_${topic} PROPERTIES TIMEOUT 60 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
endforeach()

# Complete Python publication consumed by the retained C++ reader and authority.
# Requires the enclosing Darling checkout, whose actual publisher supplies input.
add_executable(dserver_image_generation_authority_test ${host}/image_generation_authority_test.cpp
	${root}/src/image-generation.cpp ${root}/src/guest-metadata.cpp ${root}/src/startup-directories.cpp
	${root}/src/protected-installation.cpp ${root}/src/filesystem-object.cpp ${root}/src/readable-object.cpp
	${root}/src/filesystem-authority.cpp ${root}/src/filesystem-records.cpp
	${root}/src/filesystem-path-context.cpp ${root}/src/filesystem-path-resolver.cpp ${root}/src/utility.cpp)
target_compile_options(dserver_image_generation_authority_test PRIVATE -std=c++17 -pthread -Wall -Wextra -Werror)
target_link_options(dserver_image_generation_authority_test PRIVATE -pthread -Wl,--wrap=name_to_handle_at)
target_include_directories(dserver_image_generation_authority_test PRIVATE ${root}/internal-include)
if (NOT OPENSSL_INCLUDE_DIR STREQUAL "/usr/include")
	target_include_directories(dserver_image_generation_authority_test PRIVATE ${OPENSSL_INCLUDE_DIR})
endif()
target_link_libraries(dserver_image_generation_authority_test PRIVATE ${OPENSSL_CRYPTO_LIBRARY} ${LIBMOUNT_LIBRARY})
add_test(NAME darlingserver_image_generation_authority
	COMMAND python3 -B ${root}/../../../tests/image-generation-authority.py --consumer $<TARGET_FILE:dserver_image_generation_authority_test>)
set_tests_properties(darlingserver_image_generation_authority PROPERTIES TIMEOUT 90 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# The public protected type is never populated by these ordinary host controls.
# Its test translation unit includes the shared reader for held-object coverage.
add_executable(dserver_protected_generation_test ${host}/protected_generation_test.cpp
	${root}/src/guest-metadata.cpp ${root}/src/startup-directories.cpp ${root}/src/protected-installation.cpp
	${root}/src/filesystem-object.cpp ${root}/src/readable-object.cpp ${root}/src/filesystem-authority.cpp
	${root}/src/filesystem-records.cpp ${root}/src/filesystem-path-context.cpp
	${root}/src/filesystem-path-resolver.cpp ${root}/src/utility.cpp)
target_compile_options(dserver_protected_generation_test PRIVATE -std=c++17 -pthread -Wall -Wextra -Werror)
target_link_options(dserver_protected_generation_test PRIVATE -pthread -Wl,--wrap=openat,--wrap=open)
target_include_directories(dserver_protected_generation_test PRIVATE ${root}/internal-include)
if (NOT OPENSSL_INCLUDE_DIR STREQUAL "/usr/include")
	target_include_directories(dserver_protected_generation_test PRIVATE ${OPENSSL_INCLUDE_DIR})
endif()
target_link_libraries(dserver_protected_generation_test PRIVATE ${OPENSSL_CRYPTO_LIBRARY} ${LIBMOUNT_LIBRARY})
add_test(NAME darlingserver_protected_generation
	COMMAND python3 -B ${root}/tests/protected-generation.py --server-root ${root}
		--consumer $<TARGET_FILE:dserver_protected_generation_test>)
set_tests_properties(darlingserver_protected_generation PROPERTIES TIMEOUT 60 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
add_test(NAME darlingserver_startup_protected_generation
	COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/run-startup-protected-generation.sh ${CMAKE_CXX_COMPILER})
set_tests_properties(darlingserver_startup_protected_generation PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")
add_test(NAME darlingserver_native_generation_transition
	COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/run-native-generation-transition.sh ${CMAKE_CXX_COMPILER})
set_tests_properties(darlingserver_native_generation_transition PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Current-Process credential snapshots and the basic process-info transport.
add_custom_command(
	OUTPUT ${gen}/process_info_snapshot.inc ${gen}/process_info_call.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/process_info_snapshot.inc
		${host}/extract-static.sh ${root}/src/process.cpp DarlingServer::Process::credentialSnapshot
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/process_info_call.inc
		${host}/extract-static.sh ${root}/src/call.cpp DarlingServer::Call::ProcessInfo::processCall
	DEPENDS ${host}/extract-static.sh ${root}/src/process.cpp ${process_parts} ${root}/src/call.cpp
	VERBATIM
)
dserver_host_test(process_info SOURCES ${host}/process_info_test.cpp
	${root}/duct-tape/src/task-credentials.c ${root}/src/utility.cpp ${gen}/process_info_snapshot.inc ${gen}/process_info_call.inc)
target_include_directories(dserver_process_info_test BEFORE PRIVATE
	${gen}/rpc/include ${host}/credentials-stubs ${root}/duct-tape/include ${root}/include ${root}/internal-include)
target_compile_definitions(dserver_process_info_test PRIVATE
	PROCESS_INFO_SNAPSHOT_INC="${gen}/process_info_snapshot.inc"
	PROCESS_INFO_CALL_INC="${gen}/process_info_call.inc")
add_dependencies(dserver_process_info_test dserver_test_rpc)
set_tests_properties(darlingserver_process_info PROPERTIES TIMEOUT 25 FAIL_REGULAR_EXPRESSION "FAIL")

# Process-owned development path/handle state with actual task credentials,
# component I/O and an actual ordinary published generation. Native registry
# lifetime is an explicit host adapter; no public syscall route is activated.
add_custom_command(
	OUTPUT ${gen}/process_filesystem_declarations.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/process_filesystem_declarations.inc
		python3 ${host}/process-filesystem-declarations.py ${root}/internal-include/darlingserver/process.hpp
	DEPENDS ${host}/process-filesystem-declarations.py ${root}/internal-include/darlingserver/process.hpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/process_native_work_status.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/process_native_work_status.inc
		${host}/extract-static.sh ${root}/src/process.cpp DarlingServer::Process::_nativeWorkStatus DarlingServer::Process::_blockingImageWorkCurrentLocked
	DEPENDS ${host}/extract-static.sh ${root}/src/process.cpp ${process_parts}
	VERBATIM
)
add_executable(dserver_process_filesystem_test ${host}/process_filesystem_test.cpp
	${root}/src/process-filesystem.cpp ${root}/src/process-readonly-filesystem.cpp ${root}/src/filesystem-process-state.cpp
	${root}/src/process-read-delivery.cpp ${root}/src/process-directory-delivery.cpp ${root}/src/retained-image-memory.cpp
	${root}/src/process-startup-filesystem.cpp ${root}/src/startup-filesystem.cpp ${root}/src/startup-composefs-generation.cpp
	${root}/src/startup-composefs-coordinator.cpp ${root}/src/startup-composefs-selection.cpp
	${root}/src/process-fork.cpp ${root}/src/fork-reservation.cpp
	${root}/src/filesystem-open-description.cpp
	${root}/src/filesystem-path-resolver.cpp ${root}/src/filesystem-path-context.cpp
	${root}/src/filesystem-authority.cpp ${root}/src/filesystem-records.cpp ${root}/src/utility.cpp
	${root}/src/image-generation.cpp ${root}/src/guest-metadata.cpp ${root}/src/startup-directories.cpp
	${root}/src/protected-installation.cpp ${root}/src/filesystem-object.cpp ${root}/src/readable-object.cpp
	${root}/duct-tape/src/task-credentials.c ${root}/duct-tape/src/task-fork-credentials.c
	${gen}/process_filesystem_declarations.inc ${gen}/process_filesystem_lifecycle.inc)
add_custom_command(
	OUTPUT ${gen}/process_filesystem_lifecycle.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/process-filesystem-lifecycle-inc.sh ${root} ${gen}/process_filesystem_lifecycle.inc
	DEPENDS ${host}/process-filesystem-lifecycle-inc.sh ${host}/extract-static.sh ${root}/src/process.cpp ${process_parts}
	VERBATIM
)
target_include_directories(dserver_process_filesystem_test BEFORE PRIVATE
	${host}/process-filesystem-stubs ${host}/credentials-stubs
	${root}/duct-tape/include ${root}/include ${root}/internal-include)
target_include_directories(dserver_process_filesystem_test SYSTEM PRIVATE ${gen}/rpc/include)
if (TARGET generate_dserver_rpc_wrappers)
	# The enclosing server build also exposes this generated RPC header directory.
	target_include_directories(dserver_process_filesystem_test SYSTEM PRIVATE ${darlingserver_BINARY_DIR}/include)
endif()
target_compile_options(dserver_process_filesystem_test PRIVATE -pthread -Wall -Wextra -Werror -Wno-attributes
	-Wno-missing-field-initializers $<$<COMPILE_LANGUAGE:CXX>:-std=c++17> $<$<COMPILE_LANGUAGE:C>:-std=gnu11>)
target_compile_definitions(dserver_process_filesystem_test PRIVATE
	PROCESS_FILESYSTEM_DECLARATIONS="${gen}/process_filesystem_declarations.inc"
	PROCESS_FILESYSTEM_LIFECYCLE="${gen}/process_filesystem_lifecycle.inc")
target_link_options(dserver_process_filesystem_test PRIVATE -pthread
	-Wl,--wrap=dtape_task_try_lock_credentials,--wrap=dtape_task_unlock_credentials,--wrap=dtape_task_wait_for_credentials
	-Wl,--wrap=name_to_handle_at,--wrap=close,--wrap=read)
if (NOT "${dserver_sanitizers}" STREQUAL "")
	target_compile_options(dserver_process_filesystem_test PRIVATE -fsanitize=${dserver_sanitizers} -fno-omit-frame-pointer)
	target_link_options(dserver_process_filesystem_test PRIVATE -fsanitize=${dserver_sanitizers})
endif()
if (NOT OPENSSL_INCLUDE_DIR STREQUAL "/usr/include")
	target_include_directories(dserver_process_filesystem_test PRIVATE ${OPENSSL_INCLUDE_DIR})
endif()
target_link_libraries(dserver_process_filesystem_test PRIVATE ${OPENSSL_CRYPTO_LIBRARY} ${LIBMOUNT_LIBRARY})
add_dependencies(dserver_process_filesystem_test dserver_test_rpc)
get_filename_component(dserver_image_publisher_root_default "${root}/../../.." ABSOLUTE)
set(DSERVER_IMAGE_PUBLISHER_ROOT "${dserver_image_publisher_root_default}" CACHE PATH
	"Darling source tree containing the actual image publisher for Process filesystem integration controls")
add_test(NAME darlingserver_process_filesystem
	COMMAND python3 -I -B ${root}/tests/process-filesystem-generation.py
		--publisher-root ${DSERVER_IMAGE_PUBLISHER_ROOT} $<TARGET_FILE:dserver_process_filesystem_test>)
set_tests_properties(darlingserver_process_filesystem PROPERTIES TIMEOUT 75 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Handle-independent companion: exact loader body with explicit admission and
# publication models, shared retained-submission adapter and real memory writes.
add_custom_command(
	OUTPUT ${gen}/process_loader_delivery.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND python3 -I -B ${host}/process-loader-delivery-inc.py
		${root}/src/process-readonly-filesystem.cpp ${gen}/process_loader_delivery.inc
	DEPENDS ${host}/process-loader-delivery-inc.py ${root}/src/process-readonly-filesystem.cpp
	VERBATIM
)
add_executable(dserver_process_loader_delivery_test ${host}/process_loader_delivery_test.cpp
	${root}/src/retained-image-memory.cpp ${root}/src/utility.cpp
	${gen}/process_filesystem_declarations.inc ${gen}/process_loader_delivery.inc)
target_include_directories(dserver_process_loader_delivery_test BEFORE PRIVATE
	${host}/process-filesystem-stubs ${host}/credentials-stubs
	${root}/duct-tape/include ${root}/include ${root}/internal-include)
target_include_directories(dserver_process_loader_delivery_test SYSTEM PRIVATE ${gen}/rpc/include)
if (TARGET generate_dserver_rpc_wrappers)
	target_include_directories(dserver_process_loader_delivery_test SYSTEM PRIVATE ${darlingserver_BINARY_DIR}/include)
endif()
target_compile_options(dserver_process_loader_delivery_test PRIVATE -pthread -Wall -Wextra -Werror -Wno-attributes
	-Wno-missing-field-initializers -std=c++17)
target_compile_definitions(dserver_process_loader_delivery_test PRIVATE PROCESS_FILESYSTEM_CONTROLLED_WORKER=1
	PROCESS_FILESYSTEM_DECLARATIONS="${gen}/process_filesystem_declarations.inc"
	PROCESS_LOADER_DELIVERY="${gen}/process_loader_delivery.inc")
target_link_options(dserver_process_loader_delivery_test PRIVATE -pthread -Wl,--wrap=pwrite,--wrap=close)
if (NOT "${dserver_sanitizers}" STREQUAL "")
	target_compile_options(dserver_process_loader_delivery_test PRIVATE -fsanitize=${dserver_sanitizers} -fno-omit-frame-pointer)
	target_link_options(dserver_process_loader_delivery_test PRIVATE -fsanitize=${dserver_sanitizers})
endif()
add_dependencies(dserver_process_loader_delivery_test dserver_test_rpc)
add_test(NAME darlingserver_process_loader_delivery COMMAND dserver_process_loader_delivery_test)
set_tests_properties(darlingserver_process_loader_delivery PROPERTIES TIMEOUT 35 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Exact PrepareExec body and native status helper. The selection/status seam
# runs the real development resolver/authority refusal, never startup admission.
add_custom_command(
	OUTPUT ${gen}/process_prepare_exec.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND python3 -I -B ${host}/process-prepare-exec-inc.py
		${root}/src/process-readonly-filesystem.cpp ${gen}/process_prepare_exec.inc
	DEPENDS ${host}/process-prepare-exec-inc.py ${root}/src/process-readonly-filesystem.cpp
	VERBATIM
)
add_executable(dserver_process_prepare_exec_test ${host}/process_prepare_exec_test.cpp
	${root}/src/filesystem-path-resolver.cpp ${root}/src/filesystem-path-context.cpp
	${root}/src/filesystem-authority.cpp ${root}/src/filesystem-records.cpp
	${root}/src/filesystem-object.cpp ${root}/src/readable-object.cpp ${root}/src/utility.cpp
	${gen}/process_filesystem_declarations.inc ${gen}/process_native_work_status.inc ${gen}/process_prepare_exec.inc)
target_include_directories(dserver_process_prepare_exec_test BEFORE PRIVATE
	${host}/process-filesystem-stubs ${host}/credentials-stubs
	${root}/duct-tape/include ${root}/include ${root}/internal-include)
target_include_directories(dserver_process_prepare_exec_test SYSTEM PRIVATE ${gen}/rpc/include)
if (TARGET generate_dserver_rpc_wrappers)
	target_include_directories(dserver_process_prepare_exec_test SYSTEM PRIVATE ${darlingserver_BINARY_DIR}/include)
endif()
target_compile_options(dserver_process_prepare_exec_test PRIVATE -pthread -Wall -Wextra -Werror -Wno-attributes
	-Wno-missing-field-initializers -std=c++17)
target_compile_definitions(dserver_process_prepare_exec_test PRIVATE PROCESS_FILESYSTEM_CONTROLLED_WORKER=1
	PROCESS_FILESYSTEM_DECLARATIONS="${gen}/process_filesystem_declarations.inc"
	PROCESS_NATIVE_WORK_STATUS="${gen}/process_native_work_status.inc"
	PROCESS_PREPARE_EXEC="${gen}/process_prepare_exec.inc")
target_link_options(dserver_process_prepare_exec_test PRIVATE -pthread -Wl,--wrap=close)
if (NOT "${dserver_sanitizers}" STREQUAL "")
	target_compile_options(dserver_process_prepare_exec_test PRIVATE -fsanitize=${dserver_sanitizers} -fno-omit-frame-pointer)
	target_link_options(dserver_process_prepare_exec_test PRIVATE -fsanitize=${dserver_sanitizers})
endif()
if (NOT OPENSSL_INCLUDE_DIR STREQUAL "/usr/include")
	target_include_directories(dserver_process_prepare_exec_test PRIVATE ${OPENSSL_INCLUDE_DIR})
endif()
target_link_libraries(dserver_process_prepare_exec_test PRIVATE ${OPENSSL_CRYPTO_LIBRARY} ${LIBMOUNT_LIBRARY})
add_dependencies(dserver_process_prepare_exec_test dserver_test_rpc)
add_test(NAME darlingserver_process_prepare_exec
	COMMAND sh ${host}/with-temp-dir.sh $<TARGET_FILE:dserver_process_prepare_exec_test>)
set_tests_properties(darlingserver_process_prepare_exec PROPERTIES TIMEOUT 35 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Exact initial-capture work/checker/try block. Startup admission and native
# capture outcomes remain models; no selected startup identity is constructed.
add_custom_command(
	OUTPUT ${gen}/process_initial_capture.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND python3 -I -B ${host}/process-initial-capture-inc.py
		${root}/src/process-startup-filesystem.cpp ${gen}/process_initial_capture.inc
	DEPENDS ${host}/process-initial-capture-inc.py ${root}/src/process-startup-filesystem.cpp
	VERBATIM
)
add_executable(dserver_process_initial_capture_test ${host}/process_initial_capture_test.cpp
	${root}/src/utility.cpp ${gen}/process_filesystem_declarations.inc
	${gen}/process_native_work_status.inc ${gen}/process_initial_capture.inc)
target_include_directories(dserver_process_initial_capture_test BEFORE PRIVATE
	${host}/process-filesystem-stubs ${host}/credentials-stubs
	${root}/duct-tape/include ${root}/include ${root}/internal-include)
target_include_directories(dserver_process_initial_capture_test SYSTEM PRIVATE ${gen}/rpc/include)
if (TARGET generate_dserver_rpc_wrappers)
	target_include_directories(dserver_process_initial_capture_test SYSTEM PRIVATE ${darlingserver_BINARY_DIR}/include)
endif()
target_compile_options(dserver_process_initial_capture_test PRIVATE -pthread -Wall -Wextra -Werror -Wno-attributes
	-Wno-missing-field-initializers -std=c++17)
target_compile_definitions(dserver_process_initial_capture_test PRIVATE PROCESS_FILESYSTEM_CONTROLLED_WORKER=1
	PROCESS_FILESYSTEM_DECLARATIONS="${gen}/process_filesystem_declarations.inc"
	PROCESS_NATIVE_WORK_STATUS="${gen}/process_native_work_status.inc"
	PROCESS_INITIAL_CAPTURE="${gen}/process_initial_capture.inc")
target_link_options(dserver_process_initial_capture_test PRIVATE -pthread -Wl,--wrap=pthread_rwlock_rdlock,--wrap=close)
if (NOT "${dserver_sanitizers}" STREQUAL "")
	target_compile_options(dserver_process_initial_capture_test PRIVATE -fsanitize=${dserver_sanitizers} -fno-omit-frame-pointer)
	target_link_options(dserver_process_initial_capture_test PRIVATE -fsanitize=${dserver_sanitizers})
endif()
add_dependencies(dserver_process_initial_capture_test dserver_test_rpc)
add_test(NAME darlingserver_process_initial_capture COMMAND dserver_process_initial_capture_test)
set_tests_properties(darlingserver_process_initial_capture PROPERTIES TIMEOUT 35 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Full ExecStartup method, existing capture fixture and real input inspection.
# Initial admission is modeled; the final credential gate refuses publication.
add_custom_command(
	OUTPUT ${gen}/process_exec_startup.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND python3 -I -B ${host}/process-exec-startup-inc.py
		${root}/src/process.cpp ${root}/src/process-filesystem.cpp
		${host}/exec_admission_test.cpp ${gen}/process_exec_startup.inc
	DEPENDS ${host}/process-exec-startup-inc.py ${root}/src/process.cpp ${process_parts}
		${root}/src/process-filesystem.cpp ${host}/exec_admission_test.cpp
	VERBATIM
)
add_executable(dserver_process_exec_startup_test ${host}/process_exec_startup_test.cpp
	${root}/src/retained-image-memory.cpp ${root}/src/filesystem-object.cpp
	${root}/src/readable-object.cpp ${root}/src/utility.cpp
	${gen}/process_filesystem_declarations.inc ${gen}/process_exec_startup.inc)
target_include_directories(dserver_process_exec_startup_test BEFORE PRIVATE
	${host}/process-filesystem-stubs ${host}/credentials-stubs
	${root}/duct-tape/include ${root}/include ${root}/internal-include)
target_include_directories(dserver_process_exec_startup_test SYSTEM PRIVATE ${gen}/rpc/include)
if (TARGET generate_dserver_rpc_wrappers)
	target_include_directories(dserver_process_exec_startup_test SYSTEM PRIVATE ${darlingserver_BINARY_DIR}/include)
endif()
target_compile_options(dserver_process_exec_startup_test PRIVATE -pthread -Wall -Wextra -Werror -Wno-attributes
	-Wno-missing-field-initializers -std=c++17)
target_compile_definitions(dserver_process_exec_startup_test PRIVATE PROCESS_FILESYSTEM_CONTROLLED_WORKER=1
	PROCESS_FILESYSTEM_DECLARATIONS="${gen}/process_filesystem_declarations.inc"
	PROCESS_EXEC_STARTUP="${gen}/process_exec_startup.inc")
target_link_options(dserver_process_exec_startup_test PRIVATE -pthread -Wl,--wrap=pthread_rwlock_rdlock,--wrap=close,--wrap=fstat)
if (NOT "${dserver_sanitizers}" STREQUAL "")
	target_compile_options(dserver_process_exec_startup_test PRIVATE -fsanitize=${dserver_sanitizers} -fno-omit-frame-pointer)
	target_link_options(dserver_process_exec_startup_test PRIVATE -fsanitize=${dserver_sanitizers})
endif()
add_dependencies(dserver_process_exec_startup_test dserver_test_rpc)
add_test(NAME darlingserver_process_exec_startup COMMAND dserver_process_exec_startup_test)
set_tests_properties(darlingserver_process_exec_startup PROPERTIES TIMEOUT 35 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Regular-file descriptions, truthful counted progress and shared offsets.
add_executable(dserver_open_file_description_test ${host}/open_file_description_test.cpp
	${root}/src/process-fork.cpp ${root}/src/process-filesystem.cpp ${root}/src/filesystem-process-state.cpp
	${root}/src/process-read-delivery.cpp ${root}/src/process-directory-delivery.cpp ${root}/src/retained-image-memory.cpp
	${root}/src/fork-reservation.cpp
	${root}/src/filesystem-open-description.cpp
	${root}/src/filesystem-path-resolver.cpp ${root}/src/filesystem-path-context.cpp
	${root}/src/filesystem-authority.cpp ${root}/src/filesystem-records.cpp ${root}/src/utility.cpp
	${root}/src/image-generation.cpp ${root}/src/guest-metadata.cpp ${root}/src/startup-directories.cpp
	${root}/src/protected-installation.cpp ${root}/src/filesystem-object.cpp ${root}/src/readable-object.cpp
	${root}/duct-tape/src/task-credentials.c ${root}/duct-tape/src/task-fork-credentials.c
	${gen}/process_filesystem_declarations.inc ${gen}/process_native_work_status.inc)
target_include_directories(dserver_open_file_description_test BEFORE PRIVATE
	${host}/process-filesystem-stubs ${host}/credentials-stubs
	${root}/duct-tape/include ${root}/include ${root}/internal-include)
target_include_directories(dserver_open_file_description_test SYSTEM PRIVATE ${gen}/rpc/include)
if (TARGET generate_dserver_rpc_wrappers)
	# The enclosing server build also exposes this generated RPC header directory.
	target_include_directories(dserver_open_file_description_test SYSTEM PRIVATE ${darlingserver_BINARY_DIR}/include)
endif()
target_compile_options(dserver_open_file_description_test PRIVATE -pthread -Wall -Wextra -Werror -Wno-attributes
	-Wno-missing-field-initializers $<$<COMPILE_LANGUAGE:CXX>:-std=c++17> $<$<COMPILE_LANGUAGE:C>:-std=gnu11>)
target_compile_definitions(dserver_open_file_description_test PRIVATE
	PROCESS_FILESYSTEM_CONTROLLED_WORKER=1
	PROCESS_FILESYSTEM_DECLARATIONS="${gen}/process_filesystem_declarations.inc"
	PROCESS_NATIVE_WORK_STATUS="${gen}/process_native_work_status.inc")
target_link_options(dserver_open_file_description_test PRIVATE -pthread
	-Wl,--wrap=dtape_task_try_lock_credentials,--wrap=dtape_task_unlock_credentials,--wrap=dtape_task_wait_for_credentials
	-Wl,--wrap=name_to_handle_at,--wrap=close,--wrap=pread,--wrap=pwrite)
if (NOT "${dserver_sanitizers}" STREQUAL "")
	target_compile_options(dserver_open_file_description_test PRIVATE -fsanitize=${dserver_sanitizers} -fno-omit-frame-pointer)
	target_link_options(dserver_open_file_description_test PRIVATE -fsanitize=${dserver_sanitizers})
endif()
if (NOT OPENSSL_INCLUDE_DIR STREQUAL "/usr/include")
	target_include_directories(dserver_open_file_description_test PRIVATE ${OPENSSL_INCLUDE_DIR})
endif()
target_link_libraries(dserver_open_file_description_test PRIVATE ${OPENSSL_CRYPTO_LIBRARY} ${LIBMOUNT_LIBRARY})
add_dependencies(dserver_open_file_description_test dserver_test_rpc)
add_test(NAME darlingserver_open_file_description
	COMMAND python3 -I -B ${root}/tests/process-filesystem-generation.py
		--publisher-root ${DSERVER_IMAGE_PUBLISHER_ROOT} $<TARGET_FILE:dserver_open_file_description_test>)
set_tests_properties(darlingserver_open_file_description PROPERTIES TIMEOUT 75 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Real typed Composefs capture and shared authority consumer. Ordinary CTest
# covers refusal before protected input observation; positive cases require the
# parent repository's separately owned Linux VM/mount/credential fixture.
add_executable(dserver_composefs_authority_test ${host}/composefs_authority_test.cpp
	${root}/src/startup-filesystem.cpp ${root}/src/process-startup-filesystem.cpp
	${root}/src/retained-image-memory.cpp
	${root}/src/startup-composefs-generation.cpp
	${root}/src/startup-composefs-coordinator.cpp
	${root}/src/startup-composefs-selection.cpp
	${root}/src/process-fork.cpp ${root}/src/process-filesystem.cpp ${root}/src/filesystem-process-state.cpp
	${root}/src/fork-reservation.cpp ${root}/src/filesystem-open-description.cpp
	${root}/src/filesystem-path-resolver.cpp ${root}/src/filesystem-path-context.cpp
	${root}/src/filesystem-authority.cpp ${root}/src/filesystem-records.cpp ${root}/src/utility.cpp
	${root}/src/image-generation.cpp ${root}/src/guest-metadata.cpp ${root}/src/startup-directories.cpp
	${root}/src/protected-installation.cpp ${root}/src/filesystem-object.cpp ${root}/src/readable-object.cpp
	${root}/duct-tape/src/task-credentials.c ${root}/duct-tape/src/task-fork-credentials.c
	${gen}/process_filesystem_declarations.inc ${gen}/process_native_work_status.inc)
target_include_directories(dserver_composefs_authority_test BEFORE PRIVATE
	${host}/process-filesystem-stubs ${host}/credentials-stubs
	${root}/duct-tape/include ${root}/include ${root}/internal-include)
target_include_directories(dserver_composefs_authority_test SYSTEM PRIVATE ${gen}/rpc/include)
if (TARGET generate_dserver_rpc_wrappers)
	target_include_directories(dserver_composefs_authority_test SYSTEM PRIVATE ${darlingserver_BINARY_DIR}/include)
endif()
target_compile_options(dserver_composefs_authority_test PRIVATE -pthread -Wall -Wextra -Werror -Wno-attributes
	-Wno-missing-field-initializers $<$<COMPILE_LANGUAGE:CXX>:-std=c++17> $<$<COMPILE_LANGUAGE:C>:-std=gnu11>)
target_compile_definitions(dserver_composefs_authority_test PRIVATE
	PROCESS_FILESYSTEM_DECLARATIONS="${gen}/process_filesystem_declarations.inc"
	PROCESS_NATIVE_WORK_STATUS="${gen}/process_native_work_status.inc")
target_link_options(dserver_composefs_authority_test PRIVATE -pthread)
if (NOT OPENSSL_INCLUDE_DIR STREQUAL "/usr/include")
	target_include_directories(dserver_composefs_authority_test PRIVATE ${OPENSSL_INCLUDE_DIR})
endif()
target_link_libraries(dserver_composefs_authority_test PRIVATE ${OPENSSL_CRYPTO_LIBRARY} ${LIBMOUNT_LIBRARY})
# Terminal fork completion uses the real readonly session selector. The two
# bounded fixtures do not otherwise link the full descriptor RPC adapter.
if (DSERVER_QUALIFY_SUDO_TERMINAL)
    add_custom_command(
        OUTPUT ${gen}/process_readonly_selection.inc
        COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
        COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/process_readonly_selection.inc
            ${host}/extract-static.sh ${root}/src/process-readonly-filesystem.cpp Process::_selectReadonlyFilesystem
        DEPENDS ${host}/extract-static.sh ${root}/src/process-readonly-filesystem.cpp
        VERBATIM
    )
    foreach(component dserver_open_file_description_test dserver_composefs_authority_test)
        target_sources(${component} PRIVATE ${gen}/process_readonly_selection.inc)
        target_compile_definitions(${component} PRIVATE
            PROCESS_READONLY_SELECTION="${gen}/process_readonly_selection.inc")
    endforeach()
endif()
add_dependencies(dserver_composefs_authority_test dserver_test_rpc)
add_test(NAME darlingserver_composefs_authority_refusal
	COMMAND dserver_composefs_authority_test --ordinary-refusal)
set_tests_properties(darlingserver_composefs_authority_refusal PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Real startup owner and pre-worker transfer with explicit model capture and
# authority. Actual source-FD mount/capture/drop/lifetime is a separate VM gate.
add_test(NAME darlingserver_startup_composefs_generation
	COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/run-startup-composefs-generation.sh ${CMAKE_CXX_COMPILER})
set_tests_properties(darlingserver_startup_composefs_generation PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Actual coordinator protocol/process mechanics; protected mount/capture is
# qualified separately by the root repository's native Linux fixture.
add_test(NAME darlingserver_startup_composefs_coordinator
	COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/run-startup-composefs-coordinator.sh ${CMAKE_CXX_COMPILER})
set_tests_properties(darlingserver_startup_composefs_coordinator PROPERTIES TIMEOUT 45 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Strict installed selection and native-refusal/hash controls; protected
# selector acceptance and startup still require the separately owned VM.
add_test(NAME darlingserver_startup_composefs_selection
	COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/run-startup-composefs-selection.sh ${CMAKE_CXX_COMPILER})
set_tests_properties(darlingserver_startup_composefs_selection PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

add_test(NAME darlingserver_startup_filesystem
	COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/run-startup-filesystem.sh ${CMAKE_CXX_COMPILER})
set_tests_properties(darlingserver_startup_filesystem PROPERTIES TIMEOUT 60 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Ordinary source preparation; no mounted authority or successful exec claim.
add_test(NAME darlingserver_executable_preparation
	COMMAND "${CMAKE_COMMAND}" -E env "CXX=${CMAKE_CXX_COMPILER}"
		sh "${CMAKE_CURRENT_SOURCE_DIR}/run-executable-preparation.sh" "${root}")
set_tests_properties(darlingserver_executable_preparation PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# GuestDeviceReservation takes an exclusive flock on /proc/self/ns/mnt
# across processes, even when fixtures select distinct guest device numbers.
# Keep contention controls inside each test, but isolate unrelated fixtures.
set_tests_properties(
	darlingserver_filesystem_authority
	darlingserver_filesystem_mount
	darlingserver_process_filesystem
	darlingserver_open_file_description
	darlingserver_executable_preparation
	PROPERTIES RESOURCE_LOCK darlingserver_guest_device_namespace)

# Managed exec attempt accounting; native pipes with controlled monitor dispatch.
add_test(NAME darlingserver_exec_attempts
	COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run-exec-attempts.sh" "${CMAKE_CXX_COMPILER}")
set_tests_properties(darlingserver_exec_attempts PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL")

# Actual monitor registration/retirement with native epoll and allocation failures.
add_test(NAME darlingserver_monitor_registration_standalone
	COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run-monitor-registration.sh" "${CMAKE_CXX_COMPILER}")
set_tests_properties(darlingserver_monitor_registration_standalone PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Bounded generated transport controls. This does not execute a Darwin guest.
add_test(NAME darlingserver_readonly_filesystem_protocol
	COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run-readonly-filesystem-protocol.sh"
		"${CMAKE_C_COMPILER}" "${root}" "${CMAKE_CXX_COMPILER}")
set_tests_properties(darlingserver_readonly_filesystem_protocol PROPERTIES TIMEOUT 60 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Transactional vchroot publication and one-snapshot path replies with native fds.
add_test(NAME darlingserver_vchroot_publication
	COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run-vchroot-publication.sh" "${CMAKE_CXX_COMPILER}")
set_tests_properties(darlingserver_vchroot_publication PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Read-only regular-object references; no guest ownership or exec authority.
dserver_host_test(readable_object TEMP_DIR SOURCES ${host}/readable_object_test.cpp
	${root}/src/readable-object.cpp ${root}/src/filesystem-object.cpp ${root}/src/utility.cpp)
target_link_options(dserver_readable_object_test PRIVATE -Wl,--wrap=pread)
set_tests_properties(darlingserver_readable_object PROPERTIES TIMEOUT 20 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Actual generated exec handoff replies and the shared private carrier parser.
add_test(NAME darlingserver_exec_protocol_transport
	COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run-exec-protocol-transport.sh" "${CMAKE_C_COMPILER}"
		"${CMAKE_CURRENT_SOURCE_DIR}/.." "${CMAKE_CXX_COMPILER}")
set_tests_properties(darlingserver_exec_protocol_transport PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL")

# Startup-owned directory references; native descriptor tests with controlled mount endpoints.
add_test(NAME darlingserver_startup_directories
	COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run-startup-directories.sh" "${CMAKE_CXX_COMPILER}")
set_tests_properties(darlingserver_startup_directories PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Actual process-event queue/transport ordering; no public guest fence claim.
add_test(NAME darlingserver_kqchan_ordering
	COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run-kqchan-ordering.sh" "${CMAKE_CXX_COMPILER}")
set_tests_properties(darlingserver_kqchan_ordering PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# Actual partial installation catalogs and constrained lower object bindings.
add_test(NAME darlingserver_guest_metadata
    COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run-guest-metadata.sh" "${CMAKE_CXX_COMPILER}" "${CMAKE_COMMAND}")
set_tests_properties(darlingserver_guest_metadata PROPERTIES TIMEOUT 40 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

add_custom_target(dserver_lifecycle_bodies DEPENDS ${gen}/process_filesystem_lifecycle.inc)
add_dependencies(dserver_process_filesystem_test dserver_lifecycle_bodies)
dserver_host_test(exec_retirement SOURCES ${host}/exec_retirement_test.cpp)
target_include_directories(dserver_exec_retirement_test PRIVATE ${root}/internal-include ${root}/duct-tape/include)
add_dependencies(dserver_exec_retirement_test dserver_lifecycle_bodies)
target_compile_definitions(dserver_exec_retirement_test PRIVATE PROCESS_FILESYSTEM_LIFECYCLE="${gen}/process_filesystem_lifecycle.inc")
set_tests_properties(darlingserver_exec_retirement PROPERTIES TIMEOUT 10)

dserver_host_test(legacy_supervisor SOURCES ${host}/legacy_supervisor_test.cpp)
target_link_libraries(dserver_legacy_supervisor_test PRIVATE dserver_external_supervisor)
if(TARGET darling-exec-supervisor)
	target_compile_definitions(dserver_legacy_supervisor_test PRIVATE DSERVER_TEST_SUPERVISOR_EVENT=1)
	target_include_directories(dserver_legacy_supervisor_test PRIVATE ${DSERVER_SYSTEMD_INCLUDE_DIR})
	target_link_libraries(dserver_legacy_supervisor_test PRIVATE ${DSERVER_SYSTEMD_LIBRARY})
endif()
add_test(NAME darlingserver_enroll_launch COMMAND dserver_legacy_supervisor_test --enroll)
set_tests_properties(darlingserver_legacy_supervisor darlingserver_enroll_launch PROPERTIES TIMEOUT 15)

add_test(NAME darlingserver_installed_writable_config
	COMMAND python3 "${host}/installed-writable-config.py" "${CMAKE_COMMAND}")
add_test(NAME darlingserver_protected_legacy_config
	COMMAND python3 "${host}/protected-legacy-config.py" "${CMAKE_COMMAND}")
dserver_host_test(rpc_ring SOURCES ${host}/rpc_ring_test.c ${root}/rpc/rpc-ring-memory.c)
target_compile_options(dserver_rpc_ring_test PRIVATE -std=gnu11)
# the two processes wait for each other with sched_yield(), which takes a long time per turn on a busy machine
set_tests_properties(darlingserver_rpc_ring PROPERTIES TIMEOUT 300)
