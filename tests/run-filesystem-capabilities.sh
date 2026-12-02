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
#include <fcntl.h>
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
		syscalls)
			expected=EXPECT_PIN_ERROR=ENOSYS
			unexpected='defined(SYS_statx) || defined(SYS_openat2)' ;;
		mount-id)
			expected=EXPECT_PIN_ERROR=ENOTSUP
			unexpected='defined(STATX_MNT_ID)' ;;
		mount-root)
			expected=EXPECT_DOMAIN_ERROR=ENOTSUP
			unexpected='defined(STATX_ATTR_MOUNT_ROOT)' ;;
		resolution)
			expected=EXPECT_OPEN_ERROR=ENOTSUP
			unexpected='defined(RESOLVE_BENEATH) || defined(RESOLVE_NO_MAGICLINKS) || defined(RESOLVE_NO_XDEV)' ;;
		open-syscall)
			expected=EXPECT_OPEN_ERROR=ENOSYS
			unexpected='defined(SYS_openat2)' ;;
	esac
	printf 'Control: %s\n' "$control"
	# Inspect the macros after every real component include. A libc header
	# must not silently restore the declarations that this control removes.
	printf '#if %s\n#error feature-absence control restored declarations\n#endif\n' "$unexpected" |
		"$compiler" -std=c++17 -Wall -Wextra -Werror \
		-I"$root/internal-include" -include "$work/without-$control.h" \
		-include "$root/src/filesystem-object.cpp" -x c++ -c - -o "$work/component.o"
	"$compiler" -std=c++17 -Wall -Wextra -Werror -I"$root/internal-include" \
		-D"$expected" "$here/host/filesystem_object_capabilities_test.cpp" \
		"$root/src/utility.cpp" "$work/component.o" -o "$work/test"
	"$work/test"
done
