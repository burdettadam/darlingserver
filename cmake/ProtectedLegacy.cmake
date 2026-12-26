# These are installation inputs, never read from the guest or its prefix.
set(DARLING_LEGACY_GENERATION_ROOT "" CACHE STRING "Absolute protected generation directory containing tree/")
set(DARLING_LEGACY_GENERATION_ID "" CACHE STRING "Installed generation identifier (32 lowercase hex digits)")
set(DARLING_LEGACY_MANIFEST_SHA256 "" CACHE STRING "Pinned generation.json digest (64 lowercase hex digits)")
option(DARLING_LEGACY_SUPERVISOR_ENROLLMENT
    "Require native supervisor enrollment before releasing the protected legacy child" OFF)
if(DARLING_LEGACY_SUPERVISOR_ENROLLMENT AND DARLING_LEGACY_GENERATION_ROOT STREQUAL "")
    message(FATAL_ERROR "Legacy supervisor enrollment requires a protected legacy installation")
endif()

set(legacy_manifest_bytes "")
if(NOT DARLING_LEGACY_GENERATION_ROOT STREQUAL "" OR
   NOT DARLING_LEGACY_GENERATION_ID STREQUAL "" OR NOT DARLING_LEGACY_MANIFEST_SHA256 STREQUAL "")
    if(NOT DARLING_COMPOSEFS_INSTALLATION_ROOT STREQUAL "")
        message(FATAL_ERROR "Cannot select both protected legacy and Composefs installations")
    endif()
    if(NOT DARLING_MANAGED_PATH_STAT AND NOT DARLING_HELD_PATH_METADATA)
        message(FATAL_ERROR "Protected legacy startup requires held path metadata")
    endif()
    if(NOT DARLING_LEGACY_GENERATION_ROOT MATCHES "^/[-A-Za-z0-9_./+]+$" OR
       DARLING_LEGACY_GENERATION_ROOT MATCHES "(^|/)[.][.]?(/|$)|//|/$")
        message(FATAL_ERROR "Expected a canonical absolute protected generation directory")
    endif()
    string(LENGTH "${DARLING_LEGACY_GENERATION_ID}" id_length)
    string(LENGTH "${DARLING_LEGACY_MANIFEST_SHA256}" digest_length)
    if(NOT id_length EQUAL 32 OR NOT DARLING_LEGACY_GENERATION_ID MATCHES "^[0-9a-f]+$" OR
       NOT digest_length EQUAL 64 OR NOT DARLING_LEGACY_MANIFEST_SHA256 MATCHES "^[0-9a-f]+$" OR
       DARLING_LEGACY_MANIFEST_SHA256 MATCHES "^0+$")
        message(FATAL_ERROR "Expected a pinned protected generation identifier and nonzero manifest digest")
    endif()
    string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," legacy_manifest_bytes "${DARLING_LEGACY_MANIFEST_SHA256}")
endif()
configure_file("${CMAKE_CURRENT_LIST_DIR}/protected-legacy.hpp.in"
    "${CMAKE_CURRENT_BINARY_DIR}/internal-include/darlingserver/protected-legacy.hpp" @ONLY)
