# Log level checks

Host-only test, no darlingserver build needed. From the repository root:

```sh
tests/run-host.sh logging   # disabled levels are not formatted and not written
```

`logging` compiles the unchanged `src/logging.cpp` against stand-in server, process and thread
headers (`tests/host/logging-stubs`) and runs with `DSERVER_LOG_LEVEL=info`. It checks
`Log::enabled` for each level, that a debug stream never calls `operator<<` on its values or
`logToStream` on a `Loggable`, and what ends up in `<prefix>/private/var/log/dserver.log`.

Against a tree without `Log::enabled` the test does not compile.

Two additional native-child controls deny C++ allocation after preparing a long
enabled message. An implicit destructor flush must survive the failed copy.
An explicit `endLog` flush may throw, but destruction during that unwind must
not throw a second time. The exact server `f438fce97030a159570f04374c728dbf2ecfd498`
passes the original ten checks and fails these two behavioral controls. The
current implementation passes all twelve. See [async ownership](kernel-async-ownership.md)
for the independent Thread lifecycle logging-injection controls and boundaries.
