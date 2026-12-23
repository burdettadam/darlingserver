#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-legacy-projection.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"$compiler" -std=c++17 -g -O1 -Wall -Wextra -Werror -I"$root/internal-include" \
    "$root/tests/host/legacy_projection_test.cpp" "$root/src/filesystem-object.cpp" \
    "$root/src/protected-installation.cpp" "$root/src/utility.cpp" -lcrypto -o "$work/test"
mkdir "$work/fixture"
"$work/test" "$work/fixture"
if [ "${2:-ordinary}" = mounted ]; then
    # Native root operations occur only on the disposable public runner.
    [ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ]
    [ "${GITHUB_REPOSITORY:-}" = burdettadam/darling ]
    uid=$(id -u); gid=$(id -g)
    # Copy the verified test fixture binary into a new root-owned directory.
    # Mounts and their lifetime remain within a private native namespace.
    native=$(sudo -n mktemp -d /tmp/darling-legacy-native.XXXXXXXX)
    case "$native" in /tmp/darling-legacy-native.????????) ;; *) exit 1 ;; esac
    trap 'sudo -n rm -rf -- "$native"; rm -rf "$work"' EXIT HUP INT TERM
    sudo -n install -o 0 -g 0 -m 0500 "$work/test" "$native/test"
    sudo -n cmp "$work/test" "$native/test"
    sudo -n unshare --mount --propagation private /bin/bash -se -- "$native" "$uid" "$gid" <<'SH'
set -euo pipefail
native=$1 uid=$2 gid=$3
mkdir -m 0755 "$native/source" "$native/source/dir" "$native/lower"
printf 'payload' >"$native/source/dir/tool"
chmod 0755 "$native/source/dir/tool"
ln "$native/source/dir/tool" "$native/source/alias"
ln -s dir/tool "$native/source/link"
mount --bind "$native/source" "$native/lower"
trap 'umount "$native/lower"' EXIT
mount -o remount,bind,ro,nosuid,nodev "$native/lower"
"$native/test" --mounted "$native/lower" "$uid" "$gid"
SH
fi
