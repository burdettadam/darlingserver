#!/usr/bin/env python3
"""Extract the initial CaptureWork block unchanged; no startup admission model."""
import pathlib
import re
import sys

source = pathlib.Path(sys.argv[1]).read_text()
blocks = re.findall(
    r"^\t\t\tstruct CaptureWork \{\n.*?^\t\t\tcatch \(const std::system_error& error\) \{[^\n]*\n",
    source, re.M | re.S,
)
if len(blocks) != 1 or source.count("struct CaptureWork {") != 1:
    raise SystemExit("initial capture extraction requires one complete work/checker/try boundary")
pathlib.Path(sys.argv[2]).write_text(blocks[0])
