#!/usr/bin/env python3
"""Extract the actual PrepareExec consumer, mask and descriptor helper unchanged."""
import pathlib
import re
import sys

source = pathlib.Path(sys.argv[1]).read_text()
parts = []
for label, pattern in (
    ("mask", r"^constexpr uint32_t retiredCallerReasons =\n(?:\t.*\n)+"),
    ("descriptor helper", r"^int captureDescriptor\([^\n]*\n.*?^}\n"),
    ("consumer", r"^int Process::readonlyFilesystemPrepareExec\([^\n]*\n.*?^}\n"),
):
    matches = re.findall(pattern, source, re.M | re.S if label != "mask" else re.M)
    if len(matches) != 1:
        raise SystemExit("PrepareExec extraction requires one exact " + label + " boundary")
    parts.append(matches[0])
if not parts[0].rstrip().endswith(";") or "\nint Process::" in parts[2][4:]:
    raise SystemExit("PrepareExec extraction encountered a changed source boundary")
pathlib.Path(sys.argv[2]).write_text("\n".join(parts))
