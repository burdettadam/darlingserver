#!/bin/bash
# Native root provisioning and distinct numeric writer on a disposable runner.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${GITHUB_REPOSITORY:-} == burdettadam/darling && $(id -u) != 0 ]]
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/.." && pwd)
work=$(mktemp -d)
native=$(sudo -n mktemp -d /var/lib/darling-record-writer.XXXXXXXX)
case "$native" in /var/lib/darling-record-writer.????????) ;; *) exit 1 ;; esac
trap 'rm -rf -- "$work"; sudo -n rm -rf -- "$native"' EXIT
# Use an otherwise unused numeric ID; do not create accounts or modify host
# account databases. This control is restricted to the disposable runner.
writer=60000
if getent passwd "$writer" >/dev/null || getent group "$writer" >/dev/null; then
    echo "Writer identity is already allocated" >&2; exit 1
fi
[[ $(id -u) != "$writer" && $(id -g) != "$writer" ]]
if ps -eo uid=,gid= | awk -v id="$writer" '$1==id || $2==id {found=1} END {exit !found}'; then
    echo "Writer identity is already in use" >&2; exit 1
fi
"${CXX:-c++}" -std=c++17 -g -O1 -Wall -Wextra -Werror -I"$root/internal-include" -I"$root/include" -pthread \
    "$here/host/protected_writer_store_test.cpp" "$root/src/filesystem-protected-writer.cpp" \
    "$root/src/filesystem-records.cpp" "$root/src/filesystem-object.cpp" "$root/src/protected-installation.cpp" \
    "$root/src/utility.cpp" -lcrypto -o "$work/test"
sudo -n chmod 0755 "$native"
sudo -n install -m 0555 -o 0 -g 0 "$work/test" "$native/test"
sudo -n install -d -m 0755 -o 0 -g 0 "$native/unsafe"
sudo -n chmod 0775 "$native/unsafe"
sudo -n install -d -m 0700 -o "$writer" -g "$writer" "$native/store" "$native/unsafe/store"
# These native namespace pins are obtained before the separately confined
# writer starts; no process-supplied guest namespace ID selects the store.
[[ $(sudo -n stat -Lc '%d %i' /proc/self/ns/user) == "$(sudo -n stat -Lc '%d %i' /proc/1/ns/user)" ]]
read -r userDev userIno < <(sudo -n stat -Lc '%d %i' /proc/self/ns/user)
read -r mountDev mountIno < <(sudo -n stat -Lc '%d %i' /proc/self/ns/mnt)
args=("$native" "$writer" "$writer" "$(id -u)" "$(id -g)" "$userDev" "$userIno" "$mountDev" "$mountIno")
"$native/test" deny "${args[@]}"
for phase in seed resume; do
    sudo -n setpriv --reuid "$writer" --regid "$writer" --clear-groups --no-new-privs \
        "$native/test" "$phase" "${args[@]}"
    [[ $(sudo -n stat -c '%u:%g:%a' "$native/store/records") == "$writer:$writer:600" ]]
    [[ ! -r "$native/store/records" && ! -w "$native/store" ]]
done
echo "PASS: actual native guest cannot read or modify independently persisted writer records"
