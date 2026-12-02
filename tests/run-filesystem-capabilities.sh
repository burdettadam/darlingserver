#!/bin/sh
# Compile feature-absence paths without adding production test switches.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/.." && pwd)
compiler=${1:-${CXX:-c++}}
if ! printf '#include <linux/openat2.h>\n' | "$compiler" -x c++ -E - >/dev/null 2>&1; then
	echo 'BLOCKED: native openat2 declarations unavailable for feature-absence controls' >&2
	exit 2
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-filesystem-capabilities.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
cat > "$work/without-syscalls.h" <<'EOF'
#include <sys/syscall.h>
#undef SYS_statx
#undef SYS_openat2
EOF
cat > "$work/without-mount-id.h" <<'EOF'
#include <sys/stat.h>
#undef STATX_MNT_ID
EOF
cat > "$work/without-mount-root.h" <<'EOF'
#include <sys/stat.h>
#undef STATX_ATTR_MOUNT_ROOT
EOF
cat > "$work/without-resolution.h" <<'EOF'
#include <linux/openat2.h>
#undef RESOLVE_BENEATH
#undef RESOLVE_NO_MAGICLINKS
#undef RESOLVE_NO_XDEV
EOF
cat > "$work/without-open-syscall.h" <<'EOF'
#include <sys/syscall.h>
#undef SYS_openat2
EOF
for control in syscalls mount-id mount-root resolution open-syscall; do
	case "$control" in
		syscalls) expected=EXPECT_PIN_ERROR=ENOSYS ;;
		mount-id) expected=EXPECT_PIN_ERROR=ENOTSUP ;;
		mount-root) expected=EXPECT_DOMAIN_ERROR=ENOTSUP ;;
		resolution) expected=EXPECT_OPEN_ERROR=ENOTSUP ;;
		open-syscall) expected=EXPECT_OPEN_ERROR=ENOSYS ;;
	esac
	"$compiler" -std=c++17 -Wall -Wextra -Werror \
		-I"$root/internal-include" -include "$work/without-$control.h" \
		-c "$root/src/filesystem-object.cpp" -o "$work/component.o"
	"$compiler" -std=c++17 -Wall -Wextra -Werror -I"$root/internal-include" \
		-D"$expected" "$here/host/filesystem_object_capabilities_test.cpp" \
		"$root/src/utility.cpp" "$work/component.o" -o "$work/test"
	"$work/test"
done
