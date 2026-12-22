#!/bin/sh
# Usage: extract-static.sh <source.cpp> <function-name>...
# Prints each named top-level function verbatim through its closing "};" or "}".
src=$1
shift
for name in "$@"; do
	input=$src
	# Follow only the explicit implementation includes in the production driver.
	case "$src" in
		*/process.cpp|process.cpp)
			for part in $(sed -n 's/^#include "\(process-[a-z]*\.inc\)"$/\1/p' "$src"); do
				candidate="$(dirname "$src")/$part"
				[ -r "$candidate" ] || exit 1
				if grep -Fq " $name(" "$candidate"; then
					input=$candidate
					break
				fi
			done ;;
	esac
	awk -v n="$name" '
		!on && /^[^[:space:]#]/ && index($0, " " n "(") { on = 1 }
		on { print }
		on && /^};?$/ { on = 0; found = 1 }
		END { exit found ? 0 : 1 }
	' "$input" || { echo "extract-static: $name not found in $src" >&2; exit 1; }
	echo
done
