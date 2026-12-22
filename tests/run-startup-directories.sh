#!/bin/sh
# Actual startup registration, Object/FD implementations, and mount helper bodies.
# Mount syscalls are controlled endpoints; this is not a privileged mount test.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
startup_source=${2:-$root/src/darlingserver.cpp}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-startup-directories.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
set -- procFdPath moveOntoPrefix
if grep -q '^static int checkImageSource(' "$startup_source"; then
    echo '#define STARTUP_HAS_SOURCE_CHECK 1' > "$work/startup.inc"
    if grep -q 'OverlaySource\* measured' "$startup_source"; then
        echo '#define STARTUP_HAS_MOUNT_STATE 1' >> "$work/startup.inc"
    fi
    grep '^static const int mirrorStampDepth =' "$startup_source" >> "$work/startup.inc"
    set -- "$@" checkImageSource measureImage imageIdentity mirrorDirectoriesIntoPrefix
else
    echo '#define STARTUP_HAS_SOURCE_CHECK 0' > "$work/startup.inc"
fi
if grep -q 'IndexedOverlayfs,' "$startup_source"; then
    echo '#define STARTUP_HAS_INDEXED_PROFILE 1' >> "$work/startup.inc"
    sed -n '/^enum class FsMode {/,/^};/p' "$startup_source" >> "$work/startup.inc"
    grep '^static const char fsModeFileName\[\]' "$startup_source" >> "$work/startup.inc"
    set -- "$@" testEnvVar readRecordedFsMode resolveFsMode
fi
sh "$root/tests/host/extract-static.sh" "$startup_source" "$@" mountOverlayfs >> "$work/startup.inc"
binding=$(python3 -B - "$work/startup.inc" <<'PY'
from pathlib import Path
import sys
print(int('DarlingServer::FD* installedLower' in Path(sys.argv[1]).read_text()))
PY
)
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -pthread \
    -I"$root/internal-include" -DSTARTUP_HAS_BINDING="$binding" \
    -DSTARTUP_HELPERS_INC=\""$work/startup.inc"\"
if [ "${STARTUP_DIRECTORIES_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
fi
"$compiler" "$@" "$root/tests/host/startup_directories_test.cpp" \
    "$root/src/startup-directories.cpp" "$root/src/filesystem-object.cpp" \
    "$root/src/utility.cpp" "$root/src/prefix-setup.cpp" -Wl,--wrap=fstatvfs -Wl,--wrap=fcntl -Wl,--wrap=syscall -o "$work/test"
mkdir "$work/fixture"
if [ "${STARTUP_MOUNT_ONLY:-0}" = 1 ]; then
    "$work/test" "$work/fixture" --mount-only
else
    "$work/test" "$work/fixture"
fi
