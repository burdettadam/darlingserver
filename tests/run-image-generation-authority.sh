#!/bin/sh
# Actual Python publication -> retained C++ reader -> read-only authority.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "${1:-$here/..}" && pwd)
python3 -B "$root/../../../tests/image-generation-authority.py" --server-root "$root"
