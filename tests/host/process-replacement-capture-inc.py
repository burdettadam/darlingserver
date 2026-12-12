#!/usr/bin/env python3
"""Extract replacement CaptureOwners/work unchanged; no selected admission."""
import pathlib
import re
import sys

source = pathlib.Path(sys.argv[1]).read_text()
blocks = re.findall(
    r"^\t\tstruct CaptureOwners \{\n.*?^\t\tif \(!replacementMemory \|\| !replacementMemory->matches\(processIdentity, attempt\)\) return -ESTALE;\n",
    source, re.M | re.S,
)
if len(blocks) != 1 or source.count("struct CaptureOwners {") != 1:
    raise SystemExit("replacement capture extraction requires one complete owner/work/try boundary")
pathlib.Path(sys.argv[2]).write_text(blocks[0])
