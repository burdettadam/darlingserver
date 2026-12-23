#!/bin/sh
# Usage: task-construction-inc.sh <source-root> <out.inc>
# Copy the real native proc registration, kernel-task global and complete creation functions verbatim.
# The feature define lets the SAME assertions test the previous combined API.
set -eu
awk '
	/^struct dtape_proc \{/ { on = 1; found = 1; native_proc = 1 }
	/^task_t kernel_task = NULL;$/ { on = 1; found = 1 }
	/^void dtape_task_set_executable_path\(/ { on = 0; ended = 1 }
	/^void dtape_task_destroy\(/ { on = 0; ended = 1 }
	on { lines[++count] = $0 }
	/^dtape_task_t\* dtape_task_attach_kernel_context\(/ { separate_attach = 1 }
	/^dtape_task_t\* dtape_task_create_restricted_exec\(/ { restricted_exec = 1 }
	END {
		if (!found || !ended || count == 0) exit 1
		print "#define TASK_CONSTRUCTION_NATIVE_PROC " (native_proc ? 1 : 0)
		print "#define TASK_CONSTRUCTION_SEPARATE_ATTACH " (separate_attach ? 1 : 0)
		print "#define TASK_CONSTRUCTION_RESTRICTED_EXEC " (restricted_exec ? 1 : 0)
		for (i = 1; i <= count; ++i) print lines[i]
	}
' "$1/duct-tape/src/task.c" > "$2" || {
	echo "task-construction-inc: creation block not found" >&2
	exit 1
}
