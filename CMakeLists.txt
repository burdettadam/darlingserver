project(darlingserver)

cmake_minimum_required(VERSION 3.13)

# Every Mach call of every process goes through the server: without a build
# type CMake gives no optimization, which makes each call take a millisecond.
if (NOT CMAKE_BUILD_TYPE AND NOT DSERVER_ASAN AND NOT DSERVER_UBSAN)
	add_compile_options(-O2)
endif()

option(DSERVER_TOOLS "Build darlingserver tools (for debugging)" OFF)
option(DSERVER_ASAN "Build darlingserver with ASAN" OFF)
option(DSERVER_UBSAN "Build darlingserver with UBSAN" OFF)
option(DSERVER_HOST_TESTS_IN_ALL "Include host tests in the default build" ON)

if (DSERVER_TOOLS)
	add_subdirectory(tools)
endif()

if (DSERVER_ASAN)
	add_compile_definitions(
		DSERVER_ASAN=1
	)
else()
	add_compile_definitions(
		DSERVER_ASAN=0
	)
endif()

if (DSERVER_UBSAN)
	add_compile_definitions(
		DSERVER_UBSAN=1
	)
else()
	add_compile_definitions(
		DSERVER_UBSAN=0
	)
endif()

set(dserver_sanitizers "")
if (DSERVER_ASAN)
	if (NOT (dserver_sanitizers STREQUAL ""))
		set(dserver_sanitizers "${dserver_sanitizers},")
	endif()
	set(dserver_sanitizers "${dserver_sanitizers}address")
endif()
if (DSERVER_UBSAN)
	if (NOT (dserver_sanitizers STREQUAL ""))
		set(dserver_sanitizers "${dserver_sanitizers},")
	endif()
	set(dserver_sanitizers "${dserver_sanitizers}undefined")
endif()

option(DSERVER_EXTENDED_DEBUG "Build darlingserver with extended debugging support" OFF)

if (DSERVER_EXTENDED_DEBUG)
	add_compile_definitions(
		DSERVER_EXTENDED_DEBUG=1
	)
else()
	add_compile_definitions(
		DSERVER_EXTENDED_DEBUG=0
	)
endif()

option(DSERVER_SINGLE_THREADED "Only use a single thread per workqueue in darlingserver" ON)

if (DSERVER_SINGLE_THREADED)
	add_compile_definitions(
		DSERVER_SINGLE_THREADED=1
	)
else()
	add_compile_definitions(
		DSERVER_SINGLE_THREADED=0
	)
endif()

# Detect Bionic (Android/Termux) from the compiler, so that native builds on
# an Android device are recognized even when CMAKE_SYSTEM_NAME is Linux.
include(CheckCXXSourceCompiles)
check_cxx_source_compiles("
#if !defined(__ANDROID__) && !defined(__BIONIC__)
#error not Bionic
#endif
int main() { return 0; }
" DSERVER_BIONIC)

add_subdirectory(duct-tape)

set(DARLINGSERVER_INIT_PROCESS "/sbin/launchd" CACHE STRING "The init process darlingserver should execute (default is \"/sbin/launchd\")")

include_directories(
	include
	internal-include
	${CMAKE_CURRENT_BINARY_DIR}/include
	${CMAKE_CURRENT_BINARY_DIR}/internal-include
	${CMAKE_BINARY_DIR}/src/startup # for `rtsig.h`
)

option(DARLING_TEST_ATTACHED_STAT "Enable the disposable Linux VM stat fixture" OFF)
option(DARLING_TEST_FORK_BIRTH "Observe ordinary fork birth in a matched development runtime" OFF)
# The standalone Server build shares the configured SOURCES list. Keep
# disabled observers out of that list as well as the compiler commands.
set(server_test_sources "")
set(stat_fixture_arg)
if(DARLING_TEST_ATTACHED_STAT)
	set(stat_fixture_arg --test-attached-stat)
	list(APPEND server_test_sources tests/host/attached-stat-call.cpp)
endif()
if(DARLING_TEST_FORK_BIRTH)
	list(APPEND server_test_sources src/native-fork-birth.cpp)
endif()
add_custom_command(
	OUTPUT
		${CMAKE_CURRENT_BINARY_DIR}/include/darlingserver/rpc.h
		${CMAKE_CURRENT_BINARY_DIR}/internal-include/darlingserver/rpc.internal.h
		${CMAKE_CURRENT_BINARY_DIR}/src/rpc.c
	COMMAND
		${CMAKE_CURRENT_SOURCE_DIR}/scripts/generate-rpc-wrappers.py
		${CMAKE_CURRENT_BINARY_DIR}/include/darlingserver/rpc.h
		${CMAKE_CURRENT_BINARY_DIR}/internal-include/darlingserver/rpc.internal.h
		${CMAKE_CURRENT_BINARY_DIR}/src/rpc.c
		\"../include/darlingserver/rpc.h\"
		${stat_fixture_arg}
	VERBATIM
	MAIN_DEPENDENCY
		${CMAKE_CURRENT_SOURCE_DIR}/scripts/generate-rpc-wrappers.py
)

add_custom_target(generate_dserver_rpc_wrappers
	ALL
	DEPENDS
		${CMAKE_CURRENT_BINARY_DIR}/include/darlingserver/rpc.h
		${CMAKE_CURRENT_BINARY_DIR}/internal-include/darlingserver/rpc.internal.h
		${CMAKE_CURRENT_BINARY_DIR}/src/rpc.c
)

add_executable(darlingserver
	rpc/rpc-ring-memory.c
	src/rpc-ring-lane.cpp
	src/darlingserver.cpp
	src/server.cpp
	src/message.cpp
	src/call.cpp
	${server_test_sources}
	src/registry.cpp
	src/logging.cpp
	src/process.cpp
	src/process-filesystem.cpp
	src/process-readonly-filesystem.cpp
	src/process-read-delivery.cpp
	src/process-directory-delivery.cpp
	src/retained-image-memory.cpp
	src/process-fork.cpp
	src/fork-reservation.cpp
	src/thread.cpp
	src/hw-breakpoints.cpp
	src/utility.cpp
	src/kqchan.cpp
	src/kernel-control.cpp
	src/necp.cpp
	src/necp-evaluator.cpp
	src/netsrc.cpp
	src/route-lookup.cpp
	src/route-socket.cpp
	src/network-authority.cpp
	src/async-writer.cpp
	src/stack-pool.cpp
	src/system-config.cpp
	src/platform-identity.cpp
	src/iosurface.cpp
	src/code-signing.cpp
	src/trust-store.cpp
	src/prefix-setup.cpp
	src/filesystem-object.cpp
	src/startup-directories.cpp
	src/guest-metadata.cpp
	src/image-generation.cpp
	src/startup-composefs-generation.cpp
	src/startup-composefs-coordinator.cpp
	src/startup-composefs-selection.cpp
	src/startup-filesystem.cpp
	src/process-startup-filesystem.cpp
	src/filesystem-records.cpp
	src/filesystem-protected-writer.cpp
	src/filesystem-writer-channel.cpp
	src/startup-record-writer.cpp
	src/startup-writable-roots.cpp
	src/startup-writable-inventory.cpp
	src/filesystem-writer-authority.cpp
	src/filesystem-authority.cpp
	src/filesystem-path-context.cpp
	src/filesystem-path-resolver.cpp
	src/filesystem-process-state.cpp
	src/filesystem-open-description.cpp
	src/protected-installation.cpp
	src/readable-object.cpp
	src/run-mode.cpp
	src/translation-job.cpp
)

set(DARLING_COMPOSEFS_INSTALLATION_ROOT "" CACHE PATH
	"Fixed protected Composefs installation; empty keeps legacy startup (guest authority remains disabled)")
option(DSERVER_QUALIFY_ORDINARY_FORK "Disposable VM only: verify the fixed time/id child invocation" OFF)
option(DSERVER_QUALIFY_UID_OUTPUT "Verify ordinary id output over private pipes (noninstallable)" OFF)
option(DSERVER_QUALIFY_HELD_CREDENTIALS
    "Disposable VM only: verify guest credentials at a terminal supervisor stop" OFF)
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/ExternalSupervisor.cmake")

option(DARLING_COMPOSEFS_EXEC_SUPERVISOR
	"Require the native execution supervisor for the selected Composefs installation" OFF)
if (DARLING_COMPOSEFS_EXEC_SUPERVISOR AND DARLING_COMPOSEFS_INSTALLATION_ROOT STREQUAL "")
	message(FATAL_ERROR "Execution supervision requires a protected Composefs installation")
endif()
if (NOT DARLING_COMPOSEFS_INSTALLATION_ROOT STREQUAL "")
	if (NOT IS_ABSOLUTE "${DARLING_COMPOSEFS_INSTALLATION_ROOT}" OR
		DARLING_COMPOSEFS_INSTALLATION_ROOT MATCHES "[\\\\\";$\n\r]" OR
		DARLING_COMPOSEFS_INSTALLATION_ROOT MATCHES "(^|/)\\.\\.?(/|$)|//|/$")
		message(FATAL_ERROR "DARLING_COMPOSEFS_INSTALLATION_ROOT must be a canonical absolute native path")
	endif()
endif()

include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/ProtectedLegacy.cmake")
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/InstalledWritable.cmake")
# The independent service consumes the same generated installation pins as startup.
target_include_directories(dserver_external_supervisor INTERFACE
	"$<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/internal-include>")
target_compile_definitions(darlingserver PRIVATE
	$<$<BOOL:${DARLING_TEST_FORK_BIRTH}>:DARLING_TEST_FORK_BIRTH=1>
	DARLING_GUEST_METADATA_PATH="${CMAKE_INSTALL_PREFIX}/share/darling/guest-metadata"
	DARLING_COMPOSEFS_EXEC_SUPERVISOR=$<BOOL:${DARLING_COMPOSEFS_EXEC_SUPERVISOR}>
	DARLING_COMPOSEFS_INSTALLATION_ROOT="${DARLING_COMPOSEFS_INSTALLATION_ROOT}"
)

add_dependencies(darlingserver
	generate_dserver_rpc_wrappers
	rtsig_h
)

find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)
find_path(LIBMOUNT_INCLUDE_DIR NAMES libmount/libmount.h)
find_library(LIBMOUNT_LIBRARY NAMES mount)
if (NOT LIBMOUNT_INCLUDE_DIR OR NOT LIBMOUNT_LIBRARY)
    message(FATAL_ERROR "util-linux libmount development headers and library are required")
endif()
if (NOT LIBMOUNT_INCLUDE_DIR STREQUAL "/usr/include")
    include_directories(${LIBMOUNT_INCLUDE_DIR})
endif()

# Link the library file rather than OpenSSL::Crypto: the imported target adds
# its include directory (usually /usr/include) as a system include, which
# moves it ahead of the C++ standard library's headers and breaks their
# #include_next. The headers are on the default search path anyway.
if (NOT OPENSSL_INCLUDE_DIR STREQUAL "/usr/include")
	target_include_directories(darlingserver PRIVATE ${OPENSSL_INCLUDE_DIR})
endif()

target_link_libraries(darlingserver PRIVATE
	darlingserver_duct_tape
	darlingserver_dc_codesign
	${OPENSSL_CRYPTO_LIBRARY}
	${LIBMOUNT_LIBRARY}
)

find_package(LibXml2 REQUIRED)

# The code signature parser (include/darlingserver/dc_codesign.h and dc_entitlements.h).
# Host code, shared with mldr, so it is built position-independent.
add_library(darlingserver_dc_codesign STATIC
	src/codesign/dc_codesign.c
	src/codesign/dc_entitlements.c
)
set_target_properties(darlingserver_dc_codesign PROPERTIES POSITION_INDEPENDENT_CODE ON)
# <kern/cs_blobs.h> is copied into an include directory of its own, so that host code using it
# does not also see the rest of the imported XNU headers (which clash with the host's)
configure_file(duct-tape/xnu/osfmk/kern/cs_blobs.h ${CMAKE_CURRENT_BINARY_DIR}/codesign-include/kern/cs_blobs.h COPYONLY)
target_include_directories(darlingserver_dc_codesign PUBLIC
	include
	${CMAKE_CURRENT_BINARY_DIR}/codesign-include
)
if (NOT OPENSSL_INCLUDE_DIR STREQUAL "/usr/include")
	target_include_directories(darlingserver_dc_codesign PRIVATE ${OPENSSL_INCLUDE_DIR})
endif()
# Like OpenSSL above: LibXml2::LibXml2 can carry /usr/include (from pkg-config) as a
# system include directory, which breaks libstdc++'s #include_next <stdlib.h>.
target_include_directories(darlingserver_dc_codesign PUBLIC ${LIBXML2_INCLUDE_DIR})
target_link_libraries(darlingserver_dc_codesign PUBLIC
	${OPENSSL_CRYPTO_LIBRARY}
	${LIBXML2_LIBRARY}
)

option(DSERVER_ANDROID_APP "Run the ordinary server and mldr from the APK native library directory" OFF)
if (DSERVER_ANDROID_APP)
	if (NOT DSERVER_BIONIC OR NOT DARLING_COMPOSEFS_INSTALLATION_ROOT STREQUAL "" OR
			NOT DARLING_LEGACY_GENERATION_ROOT STREQUAL "" OR DSERVER_BUILD_SUPERVISOR_SERVICE)
		message(FATAL_ERROR "The APK layout requires an ordinary Bionic installation")
	endif()
	target_compile_definitions(darlingserver PRIVATE DSERVER_ANDROID_APP=1)
endif()

if (DSERVER_BIONIC)
	# The server uses libucontext directly. Named POSIX semaphores belong
	# to the loader and are not a dependency of this executable.
	find_library(LIBUCONTEXT ucontext REQUIRED)
	target_link_libraries(darlingserver PRIVATE ${LIBUCONTEXT})

	# Static util-linux archives do not carry libmount's link dependencies.
	if (LIBMOUNT_LIBRARY MATCHES "[.]a$")
		find_library(LIBBLKID_LIBRARY NAMES blkid REQUIRED)
		target_link_libraries(darlingserver PRIVATE ${LIBBLKID_LIBRARY})
	endif()
endif()

target_compile_options(darlingserver PRIVATE
	-pthread
	$<$<COMPILE_LANGUAGE:CXX>:-std=c++17>
)
target_link_options(darlingserver PRIVATE
	-pthread
	-Wl,--gc-sections
)

if (DSERVER_ASAN OR DSERVER_UBSAN)
	target_compile_options(darlingserver PRIVATE
		-fsanitize=${dserver_sanitizers}
		-fsanitize-recover=all
		-fno-omit-frame-pointer
		-g
		-Og
	)
	target_link_options(darlingserver PRIVATE
		-fsanitize=${dserver_sanitizers}
		-fsanitize-recover=all
	)
endif()

if (DSERVER_EXTENDED_DEBUG)
	target_compile_options(darlingserver PRIVATE
		-fno-omit-frame-pointer
	)
endif()

if(NOT DSERVER_QUALIFY_HELD_CREDENTIALS AND NOT DSERVER_QUALIFY_UID_OUTPUT AND NOT DSERVER_QUALIFY_ORDINARY_FORK)
    install(TARGETS darlingserver DESTINATION bin)
endif()

#file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/${DARLING_SDK_RELATIVE_PATH}/usr/include/darlingserver")
#create_symlink(
#	"${DARLING_ROOT_RELATIVE_TO_SDK}/../../../src/darlingserver/include/darlingserver/rpc.h"
#	"${CMAKE_BINARY_DIR}/${DARLING_SDK_RELATIVE_PATH}/usr/include/darlingserver/rpc.h"
#)

if (NOT "${DARLINGSERVER_INIT_PROCESS}" STREQUAL "")
	target_compile_definitions(darlingserver PRIVATE
		DARLINGSERVER_INIT_PROCESS="${DARLINGSERVER_INIT_PROCESS}"
	)
endif()

# Keep every test target and CTest entry available when a caller explicitly
# builds only the host contracts needed by its selected validation profile.
if (DSERVER_HOST_TESTS_IN_ALL)
	add_subdirectory(tests)
else()
	add_subdirectory(tests EXCLUDE_FROM_ALL)
endif()
