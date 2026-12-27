# Linked by the independent launch service, never by the guest loader.
add_library(dserver_external_supervisor STATIC EXCLUDE_FROM_ALL
	${CMAKE_CURRENT_LIST_DIR}/../src/external-supervisor.cpp
	${CMAKE_CURRENT_LIST_DIR}/../src/utility.cpp)
target_include_directories(dserver_external_supervisor PUBLIC
	${CMAKE_CURRENT_LIST_DIR}/../internal-include ${CMAKE_CURRENT_LIST_DIR}/../include)
target_compile_features(dserver_external_supervisor PUBLIC cxx_std_17)

option(DSERVER_BUILD_SUPERVISOR_SERVICE "Build the independent systemd enrollment listener" OFF)
if(DSERVER_BUILD_SUPERVISOR_SERVICE)
	if(NOT DARLING_COMPOSEFS_INSTALLATION_ROOT STREQUAL "/var/lib/darling/composefs")
		message(FATAL_ERROR "The supervisor unit requires the fixed /var/lib/darling/composefs installation")
	endif()
	find_path(DSERVER_SYSTEMD_INCLUDE_DIR systemd/sd-event.h)
	find_library(DSERVER_SYSTEMD_LIBRARY systemd)
	if(NOT DSERVER_SYSTEMD_INCLUDE_DIR OR NOT DSERVER_SYSTEMD_LIBRARY)
		message(FATAL_ERROR "The supervisor service requires libsystemd development files")
	endif()
	add_executable(darling-exec-supervisor ${CMAKE_CURRENT_LIST_DIR}/../src/supervisor-service.cpp
		${CMAKE_CURRENT_LIST_DIR}/../src/startup-composefs-selection.cpp)
	target_include_directories(darling-exec-supervisor PRIVATE ${DSERVER_SYSTEMD_INCLUDE_DIR})
	target_link_libraries(darling-exec-supervisor PRIVATE dserver_external_supervisor ${DSERVER_SYSTEMD_LIBRARY})
endif()
