#!/bin/sh
# Actual generated client transport plus scoped generated server methods.
# No Darling Server, XNU runtime, launchd or public Darwin syscall is modeled.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CC_FOR_BUILD:-${CC:-cc}}}
source_root=${2:-$root}
cxx=${3:-${CXX_FOR_BUILD:-${CXX:-c++}}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-readonly-wire.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
python3 -I "$source_root/scripts/generate-rpc-wrappers.py" \
    "$work/include/darlingserver/rpc.h" "$work/internal-include/darlingserver/rpc.internal.h" \
    "$work/src/rpc.c" '"rpc_hooks.h"'
if [ "${READONLY_PROTOCOL_EXEC_PREPARATION_ONLY:-0}" = 1 ]; then
    python3 -I "$root/tests/host/readonly-filesystem-generator-test.py" "$source_root" "$work" \
        GeneratorControls.test_exec_preparation_is_append_only
else
if [ "${READONLY_PROTOCOL_PATH_QUERIES_ONLY:-0}" = 1 ]; then
    python3 -I "$root/tests/host/readonly-filesystem-generator-test.py" "$source_root" "$work" \
        GeneratorControls.test_previous_schemas_and_call_numbers_unchanged \
        GeneratorControls.test_path_queries_are_bounded_append_only_operations
else
    python3 -I "$root/tests/host/readonly-filesystem-generator-test.py" "$source_root" "$work"
fi
set -- -D_GNU_SOURCE -std=gnu11 -g -O1 -Wall -Wextra -Werror \
    -Wno-unused-function -Wno-unused-label -Wno-sign-compare \
    -I"$work/include" -I"$work/internal-include" -I"$source_root/include" -I"$root/tests/host" \
    -DRPC_GENERATED_SOURCE=\""$work/src/rpc.c"\"
if [ "${READONLY_PROTOCOL_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
fi
if [ "${READONLY_PROTOCOL_PATH_QUERIES_ONLY:-0}" = 1 ]; then
    set -- "$@" -DREADONLY_TEST_PATH_QUERIES_ONLY
fi
"$compiler" "$@" "$root/tests/host/readonly_filesystem_protocol_test.c" -o "$work/client-test"
"$work/client-test"
if [ "${READONLY_PROTOCOL_PATH_QUERIES_ONLY:-0}" != 1 ]; then
"$compiler" "$@" -DREADONLY_TEST_NO_CLOEXEC "$root/tests/host/readonly_filesystem_protocol_test.c" -o "$work/no-cloexec-test"
"$work/no-cloexec-test"
fi
fi
python3 -I - "$work/internal-include/darlingserver/rpc.internal.h" "$work/readonly-classes.inc" <<'PY'
from pathlib import Path
import sys
source = Path(sys.argv[1]).read_text().replace('\\\n', '\n')
classes = []
for name in ('ReadonlyFilesystemStatus', 'ReadonlyFilesystemOpen', 'ReadonlyFilesystemReadAt',
             'ReadonlyFilesystemClassify', 'ReadonlyFilesystemRead', 'ReadonlyFilesystemSeek',
             'ReadonlyFilesystemDescribe', 'ReadonlyFilesystemSetFlags', 'NativePipeCreate',
             'ReadonlyFilesystemOpenPolicy', 'ReadonlyFilesystemRegularStat', 'ReadonlyFilesystemRegularPathStat', 'ReadonlyFilesystemPathStat', 'ReadonlyFilesystemPathStatDispatch', 'ReadonlyFilesystemPathStatCwd', 'ReadonlyFilesystemCwd', 'ReadonlyFilesystemOpenCwd', 'ReadonlyFilesystemClassifyDispatch', 'ReadonlyFilesystemClassifyOwnedPipe', 'ReadonlyFilesystemReadGuest', 'ReadonlyFilesystemReadvGuest',
             'ReadonlyFilesystemOpenPath', 'ReadonlyFilesystemOpenAt', 'ReadonlyFilesystemStatAt',
             'ReadonlyFilesystemDescriptorStat', 'ReadonlyFilesystemDescriptorCwd', 'ReadonlyFilesystemDescriptorPath',
             'ReadonlyFilesystemClassifyNode', 'ReadonlyFilesystemDescriptorFlags',
             'ReadonlyFilesystemDirectoryRead', 'ReadonlyFilesystemDirectorySeek',
             'ReadonlyFilesystemStatfsPath', 'ReadonlyFilesystemStatfsDescriptor',
             'ReadonlyFilesystemReadlinkPath', 'ReadonlyFilesystemReadlinkAt',
             'ReadonlyFilesystemAccessPath', 'ReadonlyFilesystemAccessAt', 'ReadonlyFilesystemPrepareExec'):
    first = source.index('class Call::' + name + ':')
    opening = source.index('{', first)
    depth, end = 1, opening + 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    if source[end] != ';':
        raise SystemExit('generated class terminator changed')
    classes.append(source[first:end + 1])
Path(sys.argv[2]).write_text('\n'.join(classes) + '\n')
PY
sh "$root/tests/host/extract-static.sh" "$source_root/src/call.cpp" \
    openReadonlyFilesystem \
    openReadonlyFilesystemNode \
    dispatchReadonlyFilesystemPathStat \
    selectedReadonlyFilesystemStatfs \
    readonlyFilesystemQueryPath \
    readlinkReadonlyFilesystem \
    accessReadonlyFilesystem \
    DarlingServer::Call::ReadonlyFilesystemStatus::processCall \
    DarlingServer::Call::ReadonlyFilesystemOpen::processCall \
    DarlingServer::Call::ReadonlyFilesystemOpenPolicy::processCall \
    DarlingServer::Call::ReadonlyFilesystemReadAt::processCall \
    DarlingServer::Call::ReadonlyFilesystemClassify::processCall \
    DarlingServer::Call::ReadonlyFilesystemRead::processCall \
    DarlingServer::Call::ReadonlyFilesystemSeek::processCall \
    DarlingServer::Call::ReadonlyFilesystemDescribe::processCall \
    DarlingServer::Call::ReadonlyFilesystemRegularStat::processCall \
    DarlingServer::Call::ReadonlyFilesystemRegularPathStat::processCall \
    DarlingServer::Call::ReadonlyFilesystemPathStat::processCall \
    DarlingServer::Call::ReadonlyFilesystemPathStatDispatch::processCall \
    DarlingServer::Call::ReadonlyFilesystemPathStatCwd::processCall \
    DarlingServer::Call::ReadonlyFilesystemCwd::processCall \
    DarlingServer::Call::ReadonlyFilesystemOpenCwd::processCall \
    DarlingServer::Call::ReadonlyFilesystemClassifyDispatch::processCall \
    DarlingServer::Call::ReadonlyFilesystemClassifyOwnedPipe::processCall \
    DarlingServer::Call::ReadonlyFilesystemReadGuest::processCall \
    DarlingServer::Call::ReadonlyFilesystemReadvGuest::processCall \
    DarlingServer::Call::ReadonlyFilesystemOpenPath::processCall \
    DarlingServer::Call::ReadonlyFilesystemOpenAt::processCall \
    DarlingServer::Call::ReadonlyFilesystemStatAt::processCall \
    DarlingServer::Call::ReadonlyFilesystemDescriptorStat::processCall \
    DarlingServer::Call::ReadonlyFilesystemDescriptorCwd::processCall \
    DarlingServer::Call::ReadonlyFilesystemDescriptorPath::processCall \
    DarlingServer::Call::ReadonlyFilesystemClassifyNode::processCall \
    DarlingServer::Call::ReadonlyFilesystemDescriptorFlags::processCall \
    DarlingServer::Call::ReadonlyFilesystemDirectoryRead::processCall \
    DarlingServer::Call::ReadonlyFilesystemDirectorySeek::processCall \
    DarlingServer::Call::ReadonlyFilesystemStatfsPath::processCall \
    DarlingServer::Call::ReadonlyFilesystemStatfsDescriptor::processCall \
    DarlingServer::Call::ReadonlyFilesystemReadlinkPath::processCall \
    DarlingServer::Call::ReadonlyFilesystemReadlinkAt::processCall \
    DarlingServer::Call::ReadonlyFilesystemAccessPath::processCall \
    DarlingServer::Call::ReadonlyFilesystemAccessAt::processCall \
    DarlingServer::Call::ReadonlyFilesystemPrepareExec::processCall \
    DarlingServer::Call::ReadonlyFilesystemSetFlags::processCall \
    DarlingServer::Call::NativePipeCreate::processCall > "$work/readonly-methods.inc"
python3 -I "$root/tests/host/extract-function.py" "$source_root/src/call.cpp" "$work/call.inc"
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -pthread \
    -I"$work/include" -I"$source_root/include" -I"$source_root/internal-include" -I"$root/tests/host"
if [ "${READONLY_PROTOCOL_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
fi
if [ "${READONLY_PROTOCOL_PATH_QUERIES_ONLY:-0}" = 1 ]; then
    set -- "$@" -DREADONLY_TEST_PATH_QUERIES_ONLY -Wno-unused-function
fi
# The existing MessageQueue int/size_t loop is outside this protocol change.
if [ "${READONLY_PROTOCOL_EXEC_PREPARATION_ONLY:-0}" = 1 ]; then
    set -- "$@" -DREADONLY_TEST_EXEC_PREPARATION_ONLY -Wno-unused-function
fi
"$cxx" "$@" -Wno-sign-compare -c "$source_root/src/message.cpp" -o "$work/message.o"
"$cxx" "$@" -DREADONLY_GENERATED_CLASSES=\""$work/readonly-classes.inc"\" \
    -DREADONLY_DISPATCH_METHODS=\""$work/readonly-methods.inc"\" \
    "$root/tests/host/readonly_filesystem_dispatch_test.cpp" "$work/message.o" \
    "$source_root/src/utility.cpp" "$root/tests/host/log_stub.cpp" \
    -Wl,--wrap=close -Wl,--wrap=malloc -o "$work/dispatch-test"
"$work/dispatch-test"
if [ "${READONLY_PROTOCOL_EXEC_PREPARATION_ONLY:-0}" = 1 ]; then exit 0; fi
if [ "${READONLY_PROTOCOL_PATH_QUERIES_ONLY:-0}" = 1 ]; then exit 0; fi
"$cxx" "$@" "$root/tests/host/readonly_filesystem_queue_test.cpp" "$work/message.o" \
    "$root/tests/host/log_stub.cpp" -o "$work/queue-test"
"$work/queue-test"
# The old dispatcher fixtures intentionally use simple Process/Thread seams.
# Keep their preexisting diagnostics separate from the generated native tests.
# The extracted legacy callFromMessage acknowledgment write is unchanged;
# retain its fortified-libc unused-result warning without failing this fixture.
# Probe the positive form. GCC silently accepts unknown negative options,
# while Clang rejects this GCC-specific option under -Werror.
if "$cxx" -Werror -Wcatch-value -x c++ -fsyntax-only /dev/null >/dev/null 2>&1; then
    set -- "$@" -Wno-catch-value
fi
"$cxx" "$@" -Wno-reorder -Wno-unused-variable -Wno-unused-function -Wno-error=unused-result \
    -DCALL_FROM_MESSAGE_INC=\""$work/call.inc"\" \
    "$root/tests/host/readonly_filesystem_registration_test.cpp" "$source_root/src/utility.cpp" \
    -o "$work/registration-test"
"$work/registration-test"
