#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "${1:-$here/..}" && pwd)
darling=$(CDPATH= cd -- "${2:-$root/../../..}" && pwd)
python3 -B "$here/protected-generation.py" --server-root "$root" --darling-root "$darling"
