#!/usr/bin/env python3
"""Extract the actual loader consumer and its cancellation mask without edits."""
import pathlib
import re
import sys

source = pathlib.Path(sys.argv[1]).read_text()
constant = re.findall(r"^constexpr uint32_t retiredCallerReasons =\n(?:\t.*\n)+", source, re.M)
method = re.findall(
    r"^int Process::readonlyFilesystemMldrPath\([^\n]*\n.*?^}\n",
    source,
    re.M | re.S,
)
if len(constant) != 1 or len(method) != 1:
    raise SystemExit("loader delivery extraction requires one exact mask and method boundary")
if not constant[0].rstrip().endswith(";") or "Process::" in method[0][4:].split("{", 1)[-1]:
    raise SystemExit("loader delivery extraction encountered a changed source boundary")
pathlib.Path(sys.argv[2]).write_text(constant[0] + "\n" + method[0])
