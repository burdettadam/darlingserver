# dserver_host_test(<topic> [TEMP_DIR] SOURCES <file>...)
# builds dserver_<topic>_test and registers it as darlingserver_<topic>;
# TEMP_DIR passes a new private directory as the program's argument
function(dserver_host_test topic)
	cmake_parse_arguments(TEST "TEMP_DIR" "" "SOURCES" ${ARGN})
	add_executable(dserver_${topic}_test ${TEST_SOURCES})
	target_compile_options(dserver_${topic}_test PRIVATE -pthread $<$<COMPILE_LANGUAGE:CXX>:-std=c++17>)
	target_link_options(dserver_${topic}_test PRIVATE -pthread)
	if (TEST_TEMP_DIR)
		add_test(NAME darlingserver_${topic} COMMAND ${host}/with-temp-dir.sh $<TARGET_FILE:dserver_${topic}_test>)
	else()
		add_test(NAME darlingserver_${topic} COMMAND dserver_${topic}_test)
	endif()
endfunction()

# Only this opt-in candidate shares identical separately built test objects.
# Do not share the fixtures whose defines or stub include order differ.
option(DSERVER_CREDENTIAL_FORK_TEST_OBJECT_REUSE "Share identical credential and call/fork host-test objects" OFF)
set(credential_common ${root}/duct-tape/src/task-credentials.c)
if (DSERVER_CREDENTIAL_FORK_TEST_OBJECT_REUSE)
	add_library(dserver_credential_common_object OBJECT ${credential_common})
	target_compile_options(dserver_credential_common_object PRIVATE -pthread -std=gnu11)
	target_include_directories(dserver_credential_common_object BEFORE PRIVATE ${host}/credentials-stubs ${root}/duct-tape/include ${root}/include)
	set(credential_common $<TARGET_OBJECTS:dserver_credential_common_object>)
endif()
