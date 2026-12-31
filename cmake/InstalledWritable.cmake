# Host installation pins only. Partial configuration must fail closed.
set(DARLING_INSTALLED_WRITABLE 0)
foreach(field INVENTORY_SHA256 PRIVATE_PARENT STORE_PARENT STORE WRITER_UID WRITER_GID SEARCH_UID SEARCH_GID)
    set(DARLING_WRITABLE_${field} "" CACHE STRING "Protected writable installation ${field}")
    if(NOT "${DARLING_WRITABLE_${field}}" STREQUAL "")
        set(DARLING_INSTALLED_WRITABLE 1)
    endif()
endforeach()
option(DARLING_COMPOSEFS_OBSERVED_STARTUP
    "Require service-observed loader startup with paired memory and standard plan escrow" OFF)
if(DARLING_COMPOSEFS_OBSERVED_STARTUP AND NOT DARLING_INSTALLED_WRITABLE)
    message(FATAL_ERROR "Observed startup requires supervised writable installation pins")
endif()
option(DSERVER_OBSERVED_USER_COMMAND "Start a fixed ordinary user command instead of guest launchd" OFF)
option(DSERVER_QUALIFY_RESTRICTED_PREPARATION
    "Allow fixed qualification arguments and optional stopped credential checks for observed commands" OFF)
# A fixed observed command can reach the supervisor's preparation stop.
# The service still requires its separate prepare-restricted policy decision.
# Neither this capability nor a prepared descriptor plan grants activation.
if(DSERVER_OBSERVED_USER_COMMAND AND DSERVER_OBSERVED_APPARMOR AND
   TARGET dserver_supervisor_installation AND TARGET darlingserver)
    target_compile_definitions(darlingserver PRIVATE DSERVER_OBSERVED_RESTRICTED_PREPARATION=1)
elseif(DSERVER_QUALIFY_RESTRICTED_PREPARATION)
    message(FATAL_ERROR "Restricted preparation requires a fixed observed command and AppArmor supervisor")
endif()
set(DSERVER_QUALIFICATION_COMMAND "" CACHE STRING
    "Fixed image and arguments for observed preparation only, separated by single spaces")
if(DSERVER_QUALIFY_UID_OUTPUT)
    if(DSERVER_QUALIFY_HELD_CREDENTIALS OR NOT DSERVER_QUALIFICATION_COMMAND MATCHES "^/usr/bin/id -(u|un|gn)$")
        message(FATAL_ERROR "UID output requires an ordinary fixed id -u, id -un or id -gn command")
    endif()
    if(DSERVER_QUALIFICATION_COMMAND MATCHES "^/usr/bin/id -[ug]n$")
        set(DSERVER_QUALIFICATION_ACCOUNT "ordinary" CACHE STRING "Expected name for the disposable UID/GID 1000 fixture")
        if(NOT DSERVER_QUALIFICATION_ACCOUNT MATCHES "^(ordinary|darling-sudo-test-auth)$")
            message(FATAL_ERROR "Name output requires a known disposable account fixture")
        endif()
        target_compile_definitions(dserver_external_supervisor PRIVATE
            "DSERVER_QUALIFY_ACCOUNT_NAME=\"${DSERVER_QUALIFICATION_ACCOUNT}\"")
    endif()
    # The supervisor and coordinator headers contain test-only state.
    add_compile_definitions(DSERVER_QUALIFY_UID_OUTPUT=1)
endif()
option(DSERVER_QUALIFY_ACCOUNT_ACCESS "Verify private account access at the terminal credential stop" OFF)
if(DSERVER_QUALIFY_ACCOUNT_ACCESS)
    if(NOT DSERVER_QUALIFY_HELD_CREDENTIALS)
        message(FATAL_ERROR "Private account qualification requires a terminal credential stop")
    endif()
    target_compile_definitions(darlingserver PRIVATE DSERVER_QUALIFY_ACCOUNT_ACCESS=1)
endif()
if(DSERVER_QUALIFY_HELD_CREDENTIALS)
    if(NOT DSERVER_QUALIFY_RESTRICTED_PREPARATION OR NOT DSERVER_QUALIFICATION_COMMAND)
        message(FATAL_ERROR "Held credentials require a fixed restricted preparation build")
    endif()
    foreach(component darlingserver darling-exec-supervisor dserver_external_supervisor dserver_supervisor_installation)
        target_compile_definitions(${component} PRIVATE DSERVER_QUALIFY_HELD_CREDENTIALS=1)
    endforeach()
endif()
if(NOT "${DSERVER_QUALIFICATION_COMMAND}" STREQUAL "")
    # Pin the image again so a cached argument list cannot follow a change
    # of init process. No shell syntax, runtime options or request data.
    string(LENGTH "${DSERVER_QUALIFICATION_COMMAND}" command_length)
    if(NOT DSERVER_QUALIFY_RESTRICTED_PREPARATION OR command_length GREATER 1024 OR
       NOT DSERVER_QUALIFICATION_COMMAND MATCHES "^/[-A-Za-z0-9_./+]+( [-A-Za-z0-9_./+]+)+$")
        message(FATAL_ERROR "Invalid fixed qualification command")
    endif()
    string(REPLACE " " ";" command_words "${DSERVER_QUALIFICATION_COMMAND}")
    list(GET command_words 0 command_image)
    if(NOT command_image STREQUAL DARLINGSERVER_INIT_PROCESS)
        message(FATAL_ERROR "Qualification command must match the observed image")
    endif()
    list(REMOVE_AT command_words 0)
    string(REPLACE ";" "\",\"" command_args "${command_words}")
    target_compile_definitions(darlingserver PRIVATE "DSERVER_QUALIFICATION_ARGS=\"${command_args}\"")
    target_compile_definitions(dserver_supervisor_installation PRIVATE
        "DSERVER_QUALIFICATION_COMMAND=\"${DSERVER_QUALIFICATION_COMMAND}\"")
endif()
if(DSERVER_OBSERVED_USER_COMMAND)
    if(NOT DARLING_COMPOSEFS_OBSERVED_STARTUP OR NOT IS_ABSOLUTE "${DARLINGSERVER_INIT_PROCESS}" OR
       NOT DARLINGSERVER_INIT_PROCESS MATCHES "^/[-A-Za-z0-9_./+]+$" OR
       DARLINGSERVER_INIT_PROCESS MATCHES "(^|/)[.][.]?(/|$)|//|/$|/launchd$")
        message(FATAL_ERROR "User commands require observed startup and an absolute non-launchd image")
    endif()
    if(TARGET dserver_supervisor_installation)
        target_compile_definitions(dserver_supervisor_installation PRIVATE
            DSERVER_OBSERVED_COMMAND_PATH="${DARLINGSERVER_INIT_PROCESS}")
    endif()
    if(TARGET darlingserver)
        target_compile_definitions(darlingserver PRIVATE DSERVER_OBSERVED_USER_COMMAND=1)
    endif()
endif()
if(DARLING_COMPOSEFS_OBSERVED_STARTUP AND TARGET darlingserver)
    target_sources(darlingserver PRIVATE "${DSERVER_MLDR_SOURCE_DIR}/initial_image.c")
    target_include_directories(darlingserver PRIVATE "${DSERVER_MLDR_SOURCE_DIR}/..")
    target_compile_definitions(darlingserver PRIVATE DSERVER_OBSERVED_INITIAL_IMAGE=1)
    if(DSERVER_OBSERVED_APPARMOR)
        target_compile_definitions(darlingserver PRIVATE DSERVER_OBSERVED_APPARMOR=1)
    endif()
endif()
if(DARLING_INSTALLED_WRITABLE)
    if(NOT DARLING_COMPOSEFS_EXEC_SUPERVISOR OR DARLING_COMPOSEFS_INSTALLATION_ROOT STREQUAL "")
        message(FATAL_ERROR "Writable startup requires supervised Composefs")
    endif()
    string(LENGTH "${DARLING_WRITABLE_INVENTORY_SHA256}" digest_length)
    if(NOT digest_length EQUAL 64 OR NOT DARLING_WRITABLE_INVENTORY_SHA256 MATCHES "^[0-9a-f]+$" OR
       DARLING_WRITABLE_INVENTORY_SHA256 MATCHES "^0+$")
        message(FATAL_ERROR "Expected an independent writable inventory digest")
    endif()
    string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," writable_bytes "${DARLING_WRITABLE_INVENTORY_SHA256}")
    foreach(field PRIVATE_PARENT STORE_PARENT)
        if(NOT DARLING_WRITABLE_${field} MATCHES "^/[-A-Za-z0-9_./+]+$" OR
           DARLING_WRITABLE_${field} MATCHES "(^|/)[.][.]?(/|$)|//|/$")
            message(FATAL_ERROR "Expected canonical absolute writable ${field}")
        endif()
    endforeach()
    if(NOT DARLING_WRITABLE_STORE MATCHES "^[-A-Za-z0-9_.+]+$" OR DARLING_WRITABLE_STORE MATCHES "^[.][.]?$")
        message(FATAL_ERROR "Expected a single writer store name")
    endif()
    foreach(field WRITER_UID WRITER_GID SEARCH_UID SEARCH_GID)
        if(NOT DARLING_WRITABLE_${field} MATCHES "^[1-9][0-9]*$" OR
           NOT DARLING_WRITABLE_${field} LESS 4294967295)
            message(FATAL_ERROR "Expected a nonzero writable ${field}")
        endif()
    endforeach()
    # Share only the independent native identity with the service. Never
    # expose storage paths, credentials or access to the record channel.
    if(TARGET dserver_supervisor_installation)
        target_compile_definitions(dserver_supervisor_installation PRIVATE
            DSERVER_DELIVER_INITIAL_IMAGE=$<BOOL:${DARLING_COMPOSEFS_OBSERVED_STARTUP}>
            DSERVER_WRITER_UID=${DARLING_WRITABLE_WRITER_UID}
            DSERVER_WRITER_GID=${DARLING_WRITABLE_WRITER_GID})
    endif()
endif()
configure_file("${CMAKE_CURRENT_LIST_DIR}/installed-writable.hpp.in"
    "${CMAKE_CURRENT_BINARY_DIR}/internal-include/darlingserver/installed-writable.hpp" @ONLY)
