# Share the native loader descriptor contract with installed startup.
set(DSERVER_MLDR_SOURCE_DIR "${CMAKE_CURRENT_LIST_DIR}/../../../startup/mldr"
	CACHE PATH "Darling native mldr source directory")

# Linked by the independent launch service, never by the guest loader.
add_library(dserver_external_supervisor STATIC EXCLUDE_FROM_ALL
	${CMAKE_CURRENT_LIST_DIR}/../src/external-supervisor.cpp
	${CMAKE_CURRENT_LIST_DIR}/../src/utility.cpp)
target_include_directories(dserver_external_supervisor PUBLIC
	${CMAKE_CURRENT_LIST_DIR}/../internal-include ${CMAKE_CURRENT_LIST_DIR}/../include)
target_compile_features(dserver_external_supervisor PUBLIC cxx_std_17)

option(DSERVER_BUILD_SUPERVISOR_SERVICE "Build the independent systemd enrollment listener" OFF)
option(DSERVER_OBSERVED_APPARMOR "Require enforcing AppArmor roles for observed startup qualification" OFF)
if(DSERVER_OBSERVED_APPARMOR AND NOT (DSERVER_BUILD_SUPERVISOR_SERVICE AND
		DARLING_COMPOSEFS_OBSERVED_STARTUP AND DSERVER_COMPOSEFS_PREFLIGHT_LIBRARY))
	message(FATAL_ERROR "AppArmor qualification requires the observed supervisor and Composefs preflight")
endif()
option(DSERVER_BUILD_ORDINARY_WORKER "Install the unprivileged foreground worker with a non-set-ID CLI" OFF)
if(DSERVER_BUILD_SUPERVISOR_SERVICE OR DSERVER_BUILD_ORDINARY_WORKER)
	find_path(DSERVER_SYSTEMD_INCLUDE_DIR systemd/sd-event.h)
	find_library(DSERVER_SYSTEMD_LIBRARY systemd)
	if(NOT DSERVER_SYSTEMD_INCLUDE_DIR OR NOT DSERVER_SYSTEMD_LIBRARY)
		message(FATAL_ERROR "Native supervisor targets require libsystemd development files")
	endif()
endif()
if(DSERVER_BUILD_ORDINARY_WORKER)
	include(GNUInstallDirs)
	if(DSERVER_BUILD_SUPERVISOR_SERVICE OR DARLING_COMPOSEFS_INSTALLATION_ROOT OR DARLING_LEGACY_GENERATION_ROOT)
		message(FATAL_ERROR "The ordinary worker needs an independent NonRoot installation")
	endif()
	if(NOT CMAKE_INSTALL_PREFIX STREQUAL "/usr" OR NOT CMAKE_INSTALL_FULL_BINDIR STREQUAL "/usr/bin")
		message(FATAL_ERROR "The ordinary worker requires /usr/bin/darling. Stage with DESTDIR.")
	endif()
	# Install the ordinary main process only. No worker unit or policy is
	# enabled. A protected CLI still refuses foreground launches.
	add_executable(darling-ordinary-worker ${CMAKE_CURRENT_LIST_DIR}/../src/ordinary-worker.cpp)
	target_include_directories(darling-ordinary-worker PRIVATE ${DSERVER_SYSTEMD_INCLUDE_DIR})
	target_link_libraries(darling-ordinary-worker PRIVATE dserver_external_supervisor ${DSERVER_SYSTEMD_LIBRARY})
	install(CODE [[
		if(NOT CMAKE_INSTALL_PREFIX STREQUAL "/usr")
			message(FATAL_ERROR "The ordinary worker requires an install prefix of /usr")
		endif()
	]] COMPONENT darling-ordinary-worker)
	install(TARGETS darling-ordinary-worker RUNTIME DESTINATION libexec COMPONENT darling-ordinary-worker)
endif()

if(DSERVER_BUILD_SUPERVISOR_SERVICE)
	# The integrated server compiles its loader path into darling-config.h.
	# An install-time --prefix cannot relocate that executable reference.
	if(TARGET darlingserver AND NOT CMAKE_INSTALL_PREFIX STREQUAL "/usr")
		message(FATAL_ERROR "Configure Darling with -DCMAKE_INSTALL_PREFIX=/usr for the execution supervisor. Use DESTDIR for staging.")
	endif()
	if(NOT DARLING_COMPOSEFS_INSTALLATION_ROOT STREQUAL "/var/lib/darling/composefs")
		message(FATAL_ERROR "The supervisor unit requires the fixed /var/lib/darling/composefs installation")
	endif()
	find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)
	if(NOT CMAKE_C_COMPILER_LOADED)
		enable_language(C)
	endif()
	# Installation verification has no event loop, socket or launch policy.
	add_library(dserver_supervisor_installation OBJECT
		${CMAKE_CURRENT_LIST_DIR}/../src/supervisor-installation.cpp
		"${DSERVER_MLDR_SOURCE_DIR}/initial_image.c"
		${CMAKE_CURRENT_LIST_DIR}/../src/filesystem-object.cpp
		${CMAKE_CURRENT_LIST_DIR}/../src/readable-object.cpp
		${CMAKE_CURRENT_LIST_DIR}/../src/startup-composefs-selection.cpp)
	target_compile_features(dserver_supervisor_installation PRIVATE cxx_std_17)
	target_include_directories(dserver_supervisor_installation PRIVATE
		${CMAKE_CURRENT_LIST_DIR}/../internal-include ${CMAKE_CURRENT_LIST_DIR}/../include
		"${CMAKE_CURRENT_BINARY_DIR}/internal-include" "${DSERVER_MLDR_SOURCE_DIR}")
	set(DSERVER_COMPOSEFS_PREFLIGHT_LIBRARY "" CACHE FILEPATH
		"Optional pinned Composefs static library for read-only supervisor startup verification")
	if(DSERVER_COMPOSEFS_PREFLIGHT_LIBRARY)
		if(NOT IS_ABSOLUTE "${DSERVER_COMPOSEFS_PREFLIGHT_LIBRARY}" OR
				NOT EXISTS "${DSERVER_COMPOSEFS_PREFLIGHT_LIBRARY}" OR
				NOT DSERVER_COMPOSEFS_PREFLIGHT_LIBRARY MATCHES "[.]a$")
			message(FATAL_ERROR "Expected an absolute path to the Composefs preflight archive")
		endif()
		target_compile_definitions(dserver_supervisor_installation PRIVATE DSERVER_COMPOSEFS_PREFLIGHT=1)
		target_link_options(dserver_supervisor_installation INTERFACE "LINKER:--gc-sections")
		target_link_libraries(dserver_supervisor_installation PUBLIC "${DSERVER_COMPOSEFS_PREFLIGHT_LIBRARY}" ${CMAKE_DL_LIBS})
	endif()
	target_link_libraries(dserver_supervisor_installation PUBLIC OpenSSL::Crypto)
	add_executable(darling-exec-supervisor ${CMAKE_CURRENT_LIST_DIR}/../src/supervisor-service.cpp)
	target_include_directories(darling-exec-supervisor PRIVATE ${DSERVER_SYSTEMD_INCLUDE_DIR})
	if(DARLING_COMPOSEFS_OBSERVED_STARTUP AND DSERVER_COMPOSEFS_PREFLIGHT_LIBRARY)
		target_sources(darling-exec-supervisor PRIVATE ${CMAKE_CURRENT_LIST_DIR}/../src/observed-startup.cpp)
		target_include_directories(darling-exec-supervisor PRIVATE "${DSERVER_MLDR_SOURCE_DIR}")
		target_compile_definitions(darling-exec-supervisor PRIVATE DSERVER_OBSERVED_STARTUP=1)
		if(DSERVER_OBSERVED_APPARMOR)
			find_path(DSERVER_APPARMOR_INCLUDE_DIR sys/apparmor.h)
			find_library(DSERVER_APPARMOR_LIBRARY apparmor)
			if(NOT DSERVER_APPARMOR_INCLUDE_DIR OR NOT DSERVER_APPARMOR_LIBRARY)
				message(FATAL_ERROR "AppArmor qualification requires libapparmor development files")
			endif()
			find_program(DSERVER_APPARMOR_PARSER apparmor_parser)
			set(policy_source "${CMAKE_CURRENT_LIST_DIR}/../tests/polkit/observed-startup.apparmor")
			set(policy_abi "/etc/apparmor.d/abi/4.0")
			set(policy_binary "${CMAKE_CURRENT_BINARY_DIR}/observed-startup.bin")
			set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${policy_source}" "${policy_abi}")
			# Compile offline only. Never load policy on the build host.
			execute_process(COMMAND "${DSERVER_APPARMOR_PARSER}" -K -Q -M "${policy_abi}"
				-o "${policy_binary}" "${policy_source}" RESULT_VARIABLE compile_result)
			if(NOT compile_result STREQUAL "0")
				message(FATAL_ERROR "Failed to compile the observed AppArmor VM policy")
			endif()
			file(SHA256 "${policy_binary}" policy_digest)
			target_sources(dserver_external_supervisor PRIVATE "${CMAKE_CURRENT_LIST_DIR}/../src/observed-apparmor.cpp")
			target_compile_definitions(dserver_external_supervisor PRIVATE DSERVER_OBSERVED_POLICY_SHA256="${policy_digest}")
			target_include_directories(dserver_external_supervisor PUBLIC ${DSERVER_APPARMOR_INCLUDE_DIR})
			target_link_libraries(dserver_external_supervisor PUBLIC ${DSERVER_APPARMOR_LIBRARY})
			target_compile_definitions(dserver_external_supervisor PUBLIC DSERVER_OBSERVED_APPARMOR=1)
			add_executable(dserver_check_role EXCLUDE_FROM_ALL
				"${CMAKE_CURRENT_LIST_DIR}/../tests/polkit/check-role.cpp")
			target_link_libraries(dserver_check_role PRIVATE dserver_external_supervisor)
		endif()
	endif()
	target_link_libraries(darling-exec-supervisor PRIVATE dserver_supervisor_installation
		dserver_external_supervisor ${DSERVER_SYSTEMD_LIBRARY})

	# Qualification profiles have no installable service, unit or policy.
	if(DSERVER_QUALIFY_HELD_CREDENTIALS OR DSERVER_QUALIFY_UID_OUTPUT OR DSERVER_QUALIFY_ORDINARY_FORK)
		return()
	endif()
	# Debian collects the native build through core_native only. Keep the
	# explicitly enabled listener and its support files in the same package.
	set(_supervisor_component darling-exec-supervisor)
	if(DEBIAN_PACKAGING)
		set(_supervisor_component core_native)
	endif()
	# The unit and the listener both use fixed native /usr paths. Stage with
	# DESTDIR so the installed paths still match. Installation never starts it.
	install(CODE [[
		if(NOT CMAKE_INSTALL_PREFIX STREQUAL "/usr")
			message(FATAL_ERROR "The execution supervisor requires an install prefix of /usr")
		endif()
	]] COMPONENT ${_supervisor_component})
	install(TARGETS darling-exec-supervisor RUNTIME DESTINATION libexec
		COMPONENT ${_supervisor_component})
	install(FILES ${CMAKE_CURRENT_LIST_DIR}/../darling-exec-supervisor.service
		DESTINATION lib/systemd/system COMPONENT ${_supervisor_component})
	install(FILES ${CMAKE_CURRENT_LIST_DIR}/../darling-exec-supervisor.sysusers
		DESTINATION lib/sysusers.d RENAME darling-exec-supervisor.conf
		COMPONENT ${_supervisor_component})
	# Register the fixed action without installing any grant rule or agent.
	install(FILES ${CMAKE_CURRENT_LIST_DIR}/../io.github.burdettadam.darling.policy
		DESTINATION share/polkit-1/actions COMPONENT ${_supervisor_component})
	unset(_supervisor_component)
endif()
