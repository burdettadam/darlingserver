#!/usr/bin/env python3
"""Share the real Process method declarations with the bounded host adapter."""
import pathlib
import sys

source = pathlib.Path(sys.argv[1]).read_text()
private_start = source.index("\t\tstd::shared_ptr<Filesystem::ProcessState> _developmentFilesystem;")
private_end = source.index("\n\n\t\t// code signing state", private_start)
public_start = source.index("\t\tint attachDevelopmentFilesystem(")
public_end = source.index("\n\t\t// Capture the available fork credential state", public_start)
fork_start = source.index("\t\tstruct SelectedForkChannels {")
fork_end = source.index("\t\tint _bindOrdinaryFork(", fork_start)
print(source[fork_start:fork_end])
print(source[private_start:private_end])
print(source[public_start:public_end])
startup_start = source.index("\t\tint execStartup(")
startup_end = source.index(";", startup_start) + 1
print(source[startup_start:startup_end])
