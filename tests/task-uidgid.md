# Guest UID and GID checks

The current test runs the [typed task operations](task-credentials.md) and
the [read-only compatibility RPC](legacy-uidgid.md). The server no longer
builds the collapsed-ID writer.

```sh
tests/task-uidgid.sh          # working tree
tests/task-uidgid.sh <rev>    # task.c at <rev>
```

The optional historical test requires a revision with `dtape_task_uidgid` in
`task.c`. At that baseline, -1 meant "leave this ID unchanged".
The historical test checks that every other value is stored and read
back, including negative ones: -2 (`nobody`, 4294967294 on macOS) and ids
above `INT32_MAX`. It also checks that the old ids are reported before the
change and that the task lock is released.
