dserver_host_test(exec_replacement_admission SOURCES ${host}/exec_replacement_admission_test.cpp)
target_include_directories(dserver_exec_replacement_admission_test PRIVATE ${root}/internal-include)

foreach(topic exec_supervisor exec_native_observers supervisor_enrollment supervisor_transport native_standard_snapshot native_exec_generation native_process_identity)
	dserver_host_test(${topic} SOURCES ${host}/${topic}_test.cpp ${root}/src/utility.cpp)
	target_include_directories(dserver_${topic}_test PRIVATE ${root}/internal-include ${root}/include)
endforeach()
target_compile_options(dserver_native_exec_generation_test PRIVATE -UNDEBUG)
dserver_host_test(native_fork_entry SOURCES ${host}/native_fork_entry_test.cpp)
target_include_directories(dserver_native_fork_entry_test PRIVATE ${root}/internal-include)
target_compile_options(dserver_native_fork_entry_test PRIVATE -UNDEBUG)
dserver_host_test(native_clone_birth SOURCES ${host}/native_clone_birth_test.cpp ${root}/src/utility.cpp)
target_include_directories(dserver_native_clone_birth_test PRIVATE ${root}/internal-include ${root}/include)
target_compile_options(dserver_native_clone_birth_test PRIVATE -UNDEBUG)

dserver_host_test(native_thread_lifecycle SOURCES ${host}/native_thread_lifecycle_test.cpp ${root}/src/utility.cpp)
target_include_directories(dserver_native_thread_lifecycle_test PRIVATE ${root}/internal-include ${root}/include)
target_compile_options(dserver_native_thread_lifecycle_test PRIVATE -UNDEBUG)

dserver_host_test(supervised_fork_receipt SOURCES ${host}/supervised_fork_receipt_test.cpp ${root}/src/message.cpp ${host}/log_stub.cpp ${root}/src/utility.cpp)
target_include_directories(dserver_supervised_fork_receipt_test PRIVATE ${root}/internal-include ${root}/include)
# Unmodified MessageQueue has an existing signed sendmmsg-count comparison.
target_compile_options(dserver_supervised_fork_receipt_test PRIVATE -UNDEBUG -Wno-error=sign-compare)
target_link_options(dserver_supervised_fork_receipt_test PRIVATE -Wl,--wrap=send)
target_compile_options(dserver_native_process_identity_test PRIVATE -UNDEBUG)
target_sources(dserver_native_exec_generation_test PRIVATE ${root}/src/retained-image-memory.cpp)
target_link_options(dserver_native_exec_generation_test PRIVATE -Wl,--wrap=waitpid,--wrap=openat,--wrap=_Znwm,--wrap=_Znam)
foreach(topic external_supervisor supervisor_session)
	dserver_host_test(${topic} SOURCES ${host}/${topic}_test.cpp)
	target_link_libraries(dserver_${topic}_test PRIVATE dserver_external_supervisor)
endforeach()
dserver_host_test(supervisor_standard_protocol SOURCES ${host}/supervisor_standard_protocol_test.cpp)
target_include_directories(dserver_supervisor_standard_protocol_test PRIVATE ${root}/internal-include ${root}/include)
dserver_host_test(capture_policy SOURCES ${host}/capture_policy_test.cpp)
target_include_directories(dserver_capture_policy_test PRIVATE ${root}/internal-include)
dserver_host_test(capture_receipt SOURCES ${host}/capture_receipt_test.cpp ${root}/src/retained-image-memory.cpp ${root}/src/utility.cpp)
target_include_directories(dserver_capture_receipt_test PRIVATE ${root}/internal-include ${root}/include)
dserver_host_test(paired_image_capture SOURCES ${host}/paired_image_capture_test.cpp ${root}/src/retained-image-memory.cpp ${root}/src/utility.cpp)
target_include_directories(dserver_paired_image_capture_test PRIVATE ${root}/internal-include ${root}/include)
target_compile_options(dserver_paired_image_capture_test PRIVATE -UNDEBUG)
target_link_options(dserver_paired_image_capture_test PRIVATE -Wl,--wrap=_Znwm)
dserver_host_test(retained_image_read SOURCES ${host}/retained_image_read_memory_test.cpp ${root}/src/utility.cpp)
target_include_directories(dserver_retained_image_read_test PRIVATE ${root}/internal-include ${root}/include)
target_compile_options(dserver_retained_image_read_test PRIVATE -UNDEBUG)
dserver_host_test(exec_policy SOURCES ${host}/exec_policy_test.cpp)
target_include_directories(dserver_exec_policy_test PRIVATE ${root}/internal-include ${root}/include ${root}/duct-tape/include)
foreach(topic exec_backend exec_credential_commit)
	dserver_host_test(${topic} SOURCES ${host}/${topic}_test.cpp ${credential_common})
	target_include_directories(dserver_${topic}_test BEFORE PRIVATE
		${host}/credentials-stubs ${root}/duct-tape/include ${root}/include ${root}/internal-include)
	target_compile_options(dserver_${topic}_test PRIVATE $<$<COMPILE_LANGUAGE:C>:-std=gnu11>)
endforeach()

# Keep the Process phase fixture incremental. The same production bodies
# are compiled by the standalone shell runner and both CMake builds.
set(exec_admission_gate ${CMAKE_CURRENT_BINARY_DIR}/process_exec_admission.inc)
add_custom_command(
	OUTPUT ${exec_admission_gate}
	COMMAND sh ${host}/exec-admission-inc.sh ${root} ${exec_admission_gate}
	DEPENDS ${host}/exec-admission-inc.sh ${host}/extract-static.sh
		${root}/src/process.cpp ${root}/src/process-admission.inc ${root}/src/process-filesystem.cpp
	VERBATIM)
dserver_host_test(exec_admission SOURCES ${host}/exec_admission_test.cpp
	${root}/src/retained-image-memory.cpp ${root}/src/utility.cpp ${exec_admission_gate})
target_include_directories(dserver_exec_admission_test PRIVATE
	${root}/internal-include ${root}/include ${root}/duct-tape/include)
target_compile_definitions(dserver_exec_admission_test PRIVATE EXEC_ADMISSION_PROCESS_GATE="${exec_admission_gate}")
target_compile_options(dserver_exec_admission_test PRIVATE -Wall -Wextra -Werror -Wno-attributes -Wno-unused-private-field)
set_tests_properties(darlingserver_exec_admission PROPERTIES FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

# A group builds only its own executables. CTest labels also work in the
# full host build. The standalone project adds convenient check targets.
function(exec_component group)
	set(targets)
	foreach(topic IN LISTS ARGN)
		list(APPEND targets dserver_${topic}_test)
		set_tests_properties(darlingserver_${topic} PROPERTIES LABELS "exec-${group}" TIMEOUT 20)
	endforeach()
	if (PROJECT_NAME STREQUAL "DarlingExecComponents")
		add_custom_target(check-${group}
			COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure -L "^exec-${group}$"
			DEPENDS ${targets} USES_TERMINAL VERBATIM)
	endif()
endfunction()
exec_component(admission exec_policy exec_replacement_admission)
exec_component(phases exec_admission)
exec_component(enrollment supervisor_enrollment external_supervisor)
exec_component(observers exec_native_observers native_process_identity native_fork_entry native_clone_birth)
exec_component(descriptors supervisor_standard_protocol native_standard_snapshot supervised_fork_receipt)
exec_component(supervisor exec_supervisor supervisor_session native_exec_generation)
exec_component(capture capture_policy supervisor_transport capture_receipt retained_image_read paired_image_capture)
exec_component(credentials exec_credential_commit exec_backend)

# Optional kernel capabilities are separate from the mandatory unit tests.
target_link_options(dserver_external_supervisor_test PRIVATE -Wl,--wrap=accept4,--wrap=recvmsg)
target_link_options(dserver_supervisor_session_test PRIVATE -Wl,--wrap=sendmsg)
add_test(NAME darlingserver_exec_runtime COMMAND dserver_external_supervisor_test --runtime)
add_test(NAME darlingserver_exec_listener COMMAND dserver_external_supervisor_test --listener)
add_test(NAME darlingserver_exec_traced COMMAND dserver_exec_supervisor_test --traced)
add_test(NAME darlingserver_native_exec_capture COMMAND dserver_native_exec_generation_test --capture)
add_test(NAME darlingserver_native_clone_birth_live COMMAND dserver_native_clone_birth_test --live)
set_tests_properties(darlingserver_exec_runtime darlingserver_exec_listener darlingserver_exec_traced darlingserver_native_exec_capture
    darlingserver_native_clone_birth_live darlingserver_native_thread_lifecycle
	PROPERTIES SKIP_RETURN_CODE 77 LABELS "exec-native" TIMEOUT 20)
if (PROJECT_NAME STREQUAL "DarlingExecComponents")
	add_custom_target(check-native
		COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure -L "^exec-native$"
		DEPENDS dserver_external_supervisor_test dserver_exec_supervisor_test dserver_native_exec_generation_test dserver_native_clone_birth_test dserver_native_thread_lifecycle_test USES_TERMINAL VERBATIM)
endif()
