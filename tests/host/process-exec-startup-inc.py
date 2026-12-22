#!/usr/bin/env python3
"""Extract the full ExecStartup method and reuse the existing capture fixture."""
import pathlib
import re
import sys

source, filesystem, fixture, output = map(pathlib.Path, sys.argv[1:])


def one(text, pattern, label):
    matches = re.findall(pattern, text, re.M | re.S)
    if len(matches) != 1:
        raise SystemExit("ExecStartup extraction requires one exact " + label + " boundary")
    return matches[0]


text = source.read_text()
if '#include "process-startup.inc"' in text:
    text = text.replace('#include "process-startup.inc"', source.with_name("process-startup.inc").read_text())
helpers = [one(text, r"^int " + name + r"\([^\n]*\n.*?^}\n", name)
           for name in ("execRuntimeRoot", "validateExecEnvironment")]
method = one(text, r"^int DarlingServer::Process::execStartup\([^\n]*\n.*?^};\n", "consumer")
if text.count("int DarlingServer::Process::execStartup(") != 1 or "\nint DarlingServer::" in method[4:]:
    raise SystemExit("ExecStartup consumer boundary changed")
status = one(text, r"^int DarlingServer::Process::_nativeWorkStatus\([^\n]*\n.*?^}\n", "native status")
observations = [one(filesystem.read_text(), r"^(?:int|bool) ExecStandardDescriptors::" + name +
                    r"\([^\n]*\n.*?^}\n", name) for name in ("observe", "sameObservation")]
capture = one(fixture.read_text(), r"^class RetainedImageMemoryFixture \{\n.*?^};\n", "existing capture fixture")
output.write_text("namespace DarlingServer {\n" + capture + "}\nnamespace {\n" +
                  "\n".join(helpers) + "}\n" + status +
                  "namespace DarlingServer::Filesystem {\n" + "\n".join(observations) + "}\n" + method)
