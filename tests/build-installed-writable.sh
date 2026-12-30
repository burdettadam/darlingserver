#!/bin/sh
# Build the isolated native inventory/record writer handoff fixture.
set -eu
cd "$(dirname "$0")/.."
"${CXX:-c++}" -std=c++17 -ffunction-sections -Wl,--gc-sections -O1 -Wall -Wextra -Werror -Wno-attributes \
    -pthread -Iinternal-include -Iinclude -Iduct-tape/include tests/host/installed_writable_test.cpp \
    src/startup-composefs-coordinator.cpp src/startup-composefs-selection.cpp src/startup-writable-inventory.cpp \
    src/startup-record-writer.cpp src/startup-writable-roots.cpp src/filesystem-writer-channel.cpp \
    src/filesystem-writer-authority.cpp src/filesystem-authority.cpp src/filesystem-protected-writer.cpp \
    src/filesystem-records.cpp src/filesystem-object.cpp src/protected-installation.cpp src/utility.cpp \
    src/readable-object.cpp src/external-supervisor.cpp -lcrypto -lmount -o "${1:?absolute output path required}"
