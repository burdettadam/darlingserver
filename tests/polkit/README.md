# Noninteractive polkit control

Use only in a disposable Linux VM with a private system bus, systemd,
polkitd, pkaction, busctl and an ordinary ubuntu account (UID/GID 1000).
Keep the production supervisor stopped and /run/darling absent. Provide
the stock polkit.service and bus policy but omit the PolicyKit1 D-Bus
activation file and authentication agents. No local rules may grant the
fixture actions. Nothing in this directory is installed by CMake.

Stage these files into the VM image before boot. Run from this directory
with ROOT pointing to the disposable image root and a target libsystemd
development package available.

```sh
test -n "$ROOT" && test "$ROOT" != / || exit 1
cc -Wall -Wextra -Werror observer.c $(pkg-config --cflags --libs libsystemd) -o "$ROOT/usr/bin/policy-observer"
install -Dm644 org.darlinghq.Fixture.conf "$ROOT/usr/share/dbus-1/system.d/org.darlinghq.Fixture.conf"
install -Dm644 org.darlinghq.fixture.policy "$ROOT/usr/share/polkit-1/actions/org.darlinghq.fixture.policy"
install -m644 check.sh "$ROOT/policy-test"
sed -e '/^RequiresMountsFor=/d' -e '/^LoadCredential=/d' \
    -e 's/^Type=.*/Type=dbus\nBusName=org.darlinghq.Fixture/' \
    -e 's|^ExecStart=.*|ExecStart=/usr/bin/policy-observer|' \
    -e '/^RuntimeDirectory/d' -e '/^SupplementaryGroups=/d' \
    ../../darling-exec-supervisor.service >"$ROOT/etc/systemd/system/policy-observer.service"
```

In the VM, start polkit.service and policy-observer.service. Verify both
action IDs with pkaction. Run `sh /policy-test online` as ubuntu in the
login session and again in a systemd user service. Stop polkit.service
and run `sh /policy-test offline` as ubuntu. Each invocation must exit 0.
The observer must stay active through the last check.

The method accepts no arguments. Only the system bus supplies the unique
sender. A valid online result requires an explicit denial and a challenge.
The offline case requires ServiceUnknown for both calls. An affirmative
response or any other error fails the test. No outcome authorizes work.
The client checks IDs and the missing runtime directory at the boundaries.
This does not establish a relationship to a supervisor child, exclude
observers, test interactive authentication or qualify an installed launch.
