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

## Ordinary socket peer

The optional `peer.cpp` adapter uses the same refusal parser with a Linux
process handle. Build it as C++17 with the native supervisor include
directories and link the VM driver to dserver_external_supervisor,
dserver_supervisor_installation, OpenSSL Crypto and libsystemd.
Keep the same two policy actions and start polkitd.

The peer checks share three seconds from request retention. Use a dedicated
bus for the worker. In the disposable VM, pause polkitd after it owns its
bus name and before sending a fresh probe. Require \`-ETIMEDOUT\` with no
reply after the shared deadline. On a second connection, shut down the
sender's write side during the wait. Require \`-EPIPE\` before the deadline.
Resume the daemon before running the original denial and challenge checks.
Neither timeout nor disconnect counts as a policy denial.

Use a separate disposable image without the production supervisor binary.
Run the test driver under the unit name darling-exec-supervisor.service
so the fixed systemd credential path matches. Keep the unit's LoadCredential
and sandbox settings. Use a oneshot driver with a private test socket and
omit RuntimeDirectory. Stage the verified read-only ComposeFS installation,
the CLI, server, loader and selected initial image at their installed paths.
The installation must select UID and GID 1000 with guest activation disabled.

Use a private AF_UNIX SOCK_SEQPACKET listener in the isolated VM. Enable
SO_PASSCRED on the listener before connecting (PassCredentials=yes for
a systemd socket). The controlled non-set-ID client must check that real, effective
and saved user and group IDs are all 1000 and keep its connection open.
Send one byte `R` with no rights from that same client. This is a test
probe only. After bounded polling for readability, pass the accepted
socket to `extern "C" int check_peer_refusals(int)`. The packet's kernel
credentials must match the original connector. On a separate connection,
have a child send the probe through the inherited socket while the connector
remains alive. Require -EPROTO before policy lookup and close that connection.
For the original sender require zero for the two expected refusals. Then have the client close its
write side while staying alive. After POLLRDHUP require -EPIPE from a
second call before closing the socket. Keep the client and observer bounded
by the VM driver's deadline.

This variant requires SO_PEERPIDFD, PIDFD_GET_INFO with PIDFD_INFO_CREDS,
and polkit support for a unix-process
subject with a pidfd. It never substitutes a numeric PID. Socket credentials
describe the connector at connection time. They cannot establish the real
IDs of a set-ID client or ownership of a later launch.
The adapter compares the pinned process's current real, effective, saved
and filesystem IDs with the ordinary fixture's expected IDs around each
policy call and checks the observed real IDs against the verified installation.
Missing or inconsistent evidence fails the control. These
snapshots cannot establish uninterrupted identity between observations.

For the unwrapped non-set-ID launcher, run the start check after the
observer checks that require an absent runtime directory. In the same
test unit that holds the installation credential, use a root-owned
runtime directory and `SupervisorEndpoint::listenAt` with `Purpose::Start`.
Pass the readable connection to `check_start_refusals`. This requires
the real start marker and the same two policy refusals as the wrapped
control. A join-only shell followed by an ordinary cold shell must
produce exactly one connection, two failing exits and no prefix.
The adapter above is separate from the installed service.

## Installed start policy

Stage the optional `darling-exec-supervisor` component under `/usr` in a
fresh VM. Use only its `io.github.burdettadam.darling.policy` file, with
no fixture policy or local authorization rule. Check the installed action
with `pkaction --action-id io.github.burdettadam.darling.start --verbose`.
Expect denial for any and inactive sessions and `auth_admin` for an active
session. The supervisor never requests interaction or retains a grant.
Run `installed-start retry` from the ordinary background system service.
Require denial and a clean service stop. This check does not exercise PAM
in the guest.

The isolated tests below use a different image. Its fixture defines the
same action for denial and challenge checks. Omit the installed policy in
that image so there is exactly one definition.

## Installed service refusal check

Use the isolated image with the deny-only start action in the fixture policy.
Install the actual supervisor unit and executable with the selected installation
and the matching non-set-ID CLI. Keep the existing hardening and use UID and GID
1000 for the client with an empty writable home at \`/trial/home\`.
Build \`installed-start.c\` with the host C compiler for the VM. With polkit
paused, run \`installed-start paused\` as that ordinary user. Resume polkit
and run \`installed-start retry\` under the same identity. Both must exit zero
with the same supervisor PID. Stopping the service must remove both sockets.

The noninteractive action is fixed by the service. A verified refusal
returns a single \`D\`. Other outcomes close the channel without granting a
launch. The fixture policy belongs only in the test image.

## Prepared request observer

Use a separate disposable VM with no production service running. Link
`prepared.cpp` against the same installation objects, external supervisor
library, libcrypto and libsystemd as the service. Include the mldr headers
and link its initial_image and image_protection objects. Keep the unit name
(the credential directory depends on it), hardening, runtime directory and
selection. Use only the observer as ExecStart and set RemainAfterExit=yes.
The observer creates a gated caller and a gated server child. Neither
executes a program or reports a birth. Keep the service capability set empty.

In this observer-only image the fixture policy must return an affirmative
decision for the ordinary test user. After readiness run `installed-start
prepare` as UID/GID 1000. Require a normal zero exit from both processes,
then stop the unit and check that /run/darling is absent. The observer
checks two one-shot withdrawals followed by a third approved request. The
caller verifies the pinned CLI and sealed image, closes standard slots,
and pre-clones the server child. It checks the private report split, pinned server inode and close-on-exec flag, release,
readiness byte, EOF and pidfd reap before checking that the launch guard
rejects the inherited service identity. The parent must reject enrollment
and reap the child. The client receives only the pending marker on the third
request, with no descriptors. This does not qualify guest credentials.
Never use this policy with the installed service.

## Installed set-ID command selection

The installed supervisor requires two independent policy decisions for a
fixed set-ID command. First it checks
`io.github.burdettadam.darling.prepare-restricted` without interaction.
The installed defaults deny this action for all subjects. Only an explicit
approval allows the normal `io.github.burdettadam.darling.start` check
for the same retained requester. Both actions carry the same details.

* `darling.command_line` identifies the fixed guest executable and arguments.
* `darling.generation` identifies the selected generation.
* `darling.manifest_sha256` and `darling.command_sha256` are lowercase hex.
* `darling.command_size`, `darling.command_uid`, `darling.command_gid` and
  `darling.command_mode` are decimal strings. Mode 04755 is sent as 2541.

For a qualification build set `DSERVER_QUALIFICATION_COMMAND` to a fixed
invocation such as `/usr/bin/sudo -k -S -- /usr/bin/id`. Its first word must
match `DARLINGSERVER_INIT_PROCESS`. Use one ASCII space between words and
never include secrets. The command is visible in build files and policy
details. The supervisor compares the exact argument boundaries at the
first loader exec stop. An empty option preserves the no-argument launch.
Use `/bin/test 101 -lt 102` with the corresponding image as an ordinary
control. This option requires restricted preparation and grants no access.
The detached standard streams cannot supply a PAM conversation.

In a disposable VM, derive expected values independently from the installed
selection, guest declarations and executable bytes. First require default
denial before prefix creation. A VM-only rule may approve preparation only
for the active local fixture user and the exact eight fields. Reject missing
or mismatched fields. Leave the start policy unchanged and require the
existing administrator challenge. Repeat with a different expected digest
and require denial. Ordinary commands use only start and omit the fields.
Host startup approval never substitutes for guest PAM or DTAPE authorization.

## Interactive preparation in an isolated VM

Use the installed start policy with no fixture policy or grant rule. Use
the same hardened preparation observer unit with `prepared --interactive`.
Only this observer accepts an explicit `I` request. The installed service
still uses noninteractive `S`. Do not retry a challenge automatically.

Run `installed-start interactive` in an active console login as ordinary.
Register a stock polkit authentication agent for that process. The VM
controller sends SIGUSR1 after registration, SIGUSR2 at the first prompt
to close the connection, then waits for the agent to confirm cancellation.
Retire the canceled terminal agent and register a fresh one for the
same requester. Reuse of the canceled agent is unqualified. Send SIGUSR1
again for a fresh prompt. Wait past the normal three-second request window
and authenticate the disposable administrator through the agent only.
Keep the new agent registered through the client exit. Require the client and observer to exit zero, with one
pending marker, no rights and no remaining children or runtime sockets
after service stop. Approval exercises gated preparation only. The
observer never executes the server or a guest image.

## Waiting CLI after the native identity drop

Run `wait-owner.cpp` as root only in a fresh disposable VM without a
listener, policy override or running supervisor. Link the external
supervisor and utility objects. Install the supervised CLI at
`/usr/bin/darling` and provide an empty mode 0700 directory at
`/var/lib/ordinary-worker` owned by ordinary (UID and GID 1000, only group
1000). Require exit zero. The first attempt supplies an invalid state
directory and checks gate withdrawal and reaping. The second executes the
installed CLI, verifies kernel sender credentials and checks child exit.
Install the matching non-set-ID server at `/usr/bin/darlingserver` for
the executable pin check. The fixture uses an inert image descriptor and a readiness byte from a
test child. It cannot establish guest startup or credential activation.

## Ordinary CLI at the exec stop

Use the disposable preparation VM and its isolated policy. Replace the
preparation observer with `observed-start.cpp`, linked the same way.
Link `exec-owner.cpp` with the external supervisor, selection objects and
libsystemd. Install it as `/fixture1290/owner`. Use the existing ordinary
probe socket in this VM only. Verify the unit contents before boot so
the older probe cannot run in place of this fixture.

For `darling-ordinary@.service` use Type=notify, the supervisor sandbox,
empty capability set and NoNewPrivileges. Omit LoadCredential,
RuntimeDirectory and RemainAfterExit from the worker. Select the ordinary
account and primary group (both 1000) and use these commands.

```ini
ExecStart=/fixture1290/owner
ExecStartPost=/fixture1290/owner --check-owner ${MAINPID}
```

Start the observer and `darling-ordinary.socket`. Run `installed-start
observed` in the ordinary login session. Each worker rejects and reaps
a mismatched identity before holding the CLI at exec. PID 1 starts the
independent checker while the observer retains the requester and child.
The first requester closes its write side after the pending marker.
Require retirement before the second request runs the fixed ordinary
`darling --version` command. Both client and observer must exit zero
with no failed worker instances. Stop the socket and observer.

The V, C and X packets are private to this fixture. The client receives
only a pending marker and EOF. This checks ordinary dispatch and cancellation.
It does not establish guest enrollment or continuous observer exclusion.
Never install the fixture policy or worker on the production path.

## Gated CLI birth check

Keep the same isolated VM and cancellation check. For a disposable supervised
launcher build only, define `DARLING_QUALIFY_UNIT_OWNER=1` when compiling
darling.c and launcher-supervisor.cpp, and link libsystemd. The normal
launcher must omit this definition. Install the candidate at /usr/bin/darling.
Verify that the worker's read-only mounts resolve the same CLI, server and
loader as the supervisor. Remove any old /opt/ordinary source overrides in
the test image while retaining the read-only mounts, ownership checks and
InaccessiblePaths for /run/darling and /var/lib/darling.

Append `--birth` to ExecStart in the observer and worker only. Keep
ExecStartPost unchanged. Set StateDirectory=ordinary-worker,
StateDirectoryMode=0700 and WorkingDirectory=/var/lib/ordinary-worker
in the worker. Run the same `installed-start observed` check.

The CLI authenticates two private report sockets against the root service.
It waits for confirmation of the manager-owned parent and its own pinned
identity while the observer returns wait ownership to the parent. The
CLI reports the newly cloned child before release. The only accepted
outcome is an authenticated abort followed by reaping and CLI exit 75.
The worker must still exit zero. No packet releases the server gate in
this build mode. This does not qualify a running server or guest.

### AppArmor role qualification

Use only inside the disposable observed-startup VM. Build the observed
supervisor with `DSERVER_OBSERVED_APPARMOR=ON` and libapparmor development
files and AppArmor 4.0 ABI. CMake runs apparmor_parser offline. Load the
resulting `observed-startup.bin` from the server build directory in the VM
before starting the unit. The supervisor requires all three kernel-exported
raw policy hashes to match that binary. Missing securityfs exports fail
closed. Any AppArmor namespace revision after the attempt starts invalidates
it, including a reload that leaves the three profiles unchanged.
Require `AppArmorProfile=darling-qual-supervisor` and `NoNewPrivileges=yes`.
The fixture is specific to the nested installed mldr path. It is never
installed by the build.

For this opt-in VM qualification, require Yama administrator-only tracing
(`kernel.yama.ptrace_scope=2`) before starting the unit. The service reads
the setting at its policy checkpoints and never changes it. In a separate
VM with default scope 0 or 1, expect refusal before prefix creation, no
ownership records and an empty service cgroup.

The service also arms inotify before sampling the scope. In a disposable
VM with scope 2, wait for prefix creation during an authenticated launch,
then write the same value 2 through the watched procfs mount. Require
the supervisor to fail and the service cgroup to drain even though the
value still reads 2. Repeat in a clean VM without the write and require
successful exit. The watch treats a writable close or a lost watch as
invalidation. Its coverage is limited to events on that procfs inode.

The qualification caller requires Linux `clone3` with `CLONE_PIDFD` and
`CLONE_CLEAR_SIGHAND`. An unsupported or filtered call fails closed. The
caller inherits the supervisor label until it stacks the runtime role.
It cannot run a caught signal handler inherited from the supervisor.
The parent waits on the private gate under the original deadline and
checks the caller's role and creation pidfd before release.

The direct caller stacks the runtime role before group lookup and server
creation. The server and loader inherit it. The CLI adds the client role
before dropping IDs. The runtime role denies tracing but preserves the
read checks used to verify the waiting child's namespaces.
An exec-time secure profile transition instead sets AT_SECURE on
the waiting CLI, which must reject privileged invocations. Verify both
role stacks before guest release and the runtime stack on held loader
generations. For the negative case omit the client stacking rule in a
fresh VM while keeping the original supervisor binary. Require a failed
unit, an empty service cgroup and no prefix or ownership records. Separately,
load an unrelated inert profile after darlingserver starts. Require the
attempt to fail and drain even though the role hashes still match. For the positive case require the observed ordinary
program to exit successfully and the service cgroup to drain.

In a fresh restricted qualification VM, require
`kernel.apparmor_restrict_unprivileged_unconfined=1` before loading the
three profiles. Verify this before locking policy. The VM kernel can deny
later reads. Restricted startup rejects additional top-level profiles.
Build the opt-in `dserver_check_role` target and stage it root-owned,
mode 0755 at `/usr/bin/check-role` in the VM. After locking and before
starting the supervisor, require both commands to exit zero.

```sh
setpriv --reuid=1000 --regid=1000 --groups=1000 /usr/bin/check-role direct
setpriv --reuid=1000 --regid=1000 --groups=1000 /usr/bin/check-role exec
```

Each fresh process checks its ordinary IDs and group, plus empty inheritable,
permitted, effective and ambient capability sets. It must start unconfined
and observe either a denied profile request
or the supervisor profile stacked with unconfined. A failed exec after an
accepted request is inconclusive and fails the test. These checks cover
only the two tested transitions. They do not establish what permissions
a stacked task has or exclude prior observers.

For a selected set-ID command the disposable VM must report `Y` at
`/sys/module/apparmor/parameters/lock_policy` after loading the profiles
and before launch. The supervisor only reads this sysfs attribute. Never
lock a shared host for this test. Compare two fresh snapshots. With an
unlocked policy require refusal before caller creation, no prefix and no
ownership records. With a locked policy require the existing role, hash,
revision and tracing checks through the held stop. Use the ordinary launch
for the policy reload control. The lock covers AppArmor policy loading.
Yama scope remains subject to the separate procfs watch described above.

This focused policy leaves other host operations broadly permitted. It
cannot prove exclusive access to the supervisor role, immutable host policy,
or retirement of earlier observers. Never use a matching label as a
credential grant. Neither case qualifies sudo or guest authentication.

### Direct guest command identity

For a fixed user command, configure the observed writable installation with
`-DDSERVER_OBSERVED_USER_COMMAND=ON -DDARLINGSERVER_INIT_PROCESS=/usr/bin/id`.
Leave this option off for normal launchd startup. The server rejects
`DSERVER_INIT` overrides in command mode. The initial vchroot task requires
the enrolled native process and held completion. Before guest IPC opens,
DTAPE initializes real, effective and saved IDs from the ordinary account
verified during installation selection and permanent native credential drop.
Host supplementary groups are not imported. Descendants inherit guest state.

Run the task construction test for the initial IDs and token publication.
For the live case require the same supervised successful exit and drain as
above. An ordinary exit alone cannot verify a subsequent set-ID transition.

For a one-shot ordinary command in the isolated AppArmor VM, select
`/usr/bin/pam-tty` at build time and leave restricted qualification off.
Use `--run-selected ordinary` instead of `--observe-exit ordinary` in the
disposable service. Before starting the authenticated client run
`selected-command-refusals.sh` inside the VM. Then have the existing
ordinary login client exec `darling --run-selected /usr/bin/pam-tty`
after its agent is ready. Require status 0 from both services and the
same ownership, cgroup and terminal cleanup as the observed-exit test.

The request contains the opcode and the exact installed selection (up
to 39 bytes). With no fixed arguments this is the guest path. To verify
argument delivery, set `DARLINGSERVER_INIT_PROCESS=/bin/test` and
`DSERVER_SELECTED_COMMAND=/bin/test 101 -lt 102` in the observed build.
First require refusal of the same request ending in 103. Then run
`darling --run-selected '/bin/test 101 -lt 102'` and require status 0
from both services. The quoted text is one identifier. The service uses
the immutable argument list from the build. It accepts no client
arguments, environment or descriptors. A normal exit returns its exact
status after observer cleanup. A lost reply must never trigger a retry.
Upgrade the launcher and supervisor together. The new request opcode
prevents dispatch to a peer expecting the old zero-only protocol.

For the nonzero case, select `/usr/bin/grep` and invoke
`darling --run-selected /usr/bin/grep` without a pattern. Require client
status 2 and supervisor status 0. A generic client failure (1) fails this
check. With the same image, `--observe-exit` and `--authenticate-start`
must still fail because a startup probe requires a zero exit. The
default service remains unchanged.

### Terminal credential check in the disposable Linux VM

The installed AppArmor user-command path requires both the restricted
preparation decision and separate startup authentication for a fixed
set-ID image. With qualification off, the policy sees the image path alone.
The server can prepare the first replacement through its completion stop.
The ordinary completion rule still refuses restricted activation.

Build the disposable fixture with `DSERVER_QUALIFY_RESTRICTED_PREPARATION=ON`,
`DSERVER_QUALIFY_HELD_CREDENTIALS=ON`, init `/usr/bin/sudo` and fixed
`DSERVER_QUALIFICATION_COMMAND=/usr/bin/sudo -k -S -- /usr/bin/id`.
Both executables are excluded from installation in this build.
Stage the adjacent held-credentials policy only inside the isolated VM.
Use `ProtectSystem=full`, `ProtectHome=yes` and `InaccessiblePaths=/run/user`
in its disposable observe-exit service. Keep the installed service's stricter
policy intact. The supervisor checks the native dependency roots and masked
home directories at both loader stops and again through terminal publication.
Require the same local active requester and pinned selection, image, metadata
and arguments for both noninteractive decisions. Keep the separate interactive
administrator start decision. With only preparation granted, require denial
before prefix or bootstrap creation.

In a fresh snapshot with both decisions granted, run `sh held-credentials.sh`
after loading and locking the observed profiles and starting polkit. The VM
provides the ordinary-start unit, the supervisor in observe-exit mode and
the one-use startup agent under /fixture1290. The script checks refusal of
an unrelated request, samples the native traced init identity, requires
manager status 76 and client failure, and checks service teardown.
Status 76 means DTAPE published and verified credentials with the task
stopped. No release acknowledgement is possible. This does not exercise
guest PAM, command execution or normal session cleanup.

For the disposable PAM account image, first qualify ordinary /usr/bin/id -un
and -gn separately with DSERVER_QUALIFY_UID_OUTPUT and the fixture's
DSERVER_QUALIFICATION_ACCOUNT. Then select the pinned upstream sudo command
in the held build and enable DSERVER_QUALIFY_ACCOUNT_ACCESS. Status 76 also
requires denial for the original caller and a successful read-only open of
the same guest /etc/master.passwd using the verified DTAPE identity. Both
checks run at the stop. Neither reads contents nor exports a descriptor.

Enable DSERVER_QUALIFY_HELD_STREAMS in that same held build to require
three private pipes in place of detached standard descriptors. The server
checks the original startup grants and the supervisor issues independent
descriptions on the paired pipes. At completion, each slot must have its
own matching guard in addition to the separate server lifetime FIFO.
Run held-credentials.sh unchanged. No authentication input is sent.
Before reporting status 76 the supervisor drops its copies of the guest
endpoints and waits for the pinned server to exit. It requires no remaining
stdin readers and immediate EOF with no data on both output pipes. These
checks cover forced termination only.

With both stream and account checks enabled, DSERVER_QUALIFY_EXEC_DECISION
adds a one-use policy decision. Stage the adjacent qualify-restricted-exec
policy only in the disposable VM. In a fresh snapshot granting only the
previous actions, require explicit denial for the same active local caller
before prefix or bootstrap creation. In another snapshot add the execution
action with identical subject, selection, command and image constraints.
Run held-credentials.sh with interactive start approval. Status 76 requires
consumption before the first held reply and revalidation at verified
publication. This build never acknowledges release.

For the execution decision use isolated-exec.service as the disposable
VM unit. Use snapshot disks with no host shares or network adapter. Before
starting the service, bind /var/lib and /ownership onto themselves recursively
in the VM and remount those binds nosuid,nodev. Keep the selected volume
at /var/lib/darling read-only,nosuid,nodev. This fixture has only the selected
volume, dbus, polkit-1 and darling-owner under /var/lib. Keep the state
directory on its parent's mount for the protected openat2 lookup.
The supervisor requires a private network distinct from PID 1, a read-only
system root and the state mount flags at the loader and credential stops.

### Isolated sudo exit checks

Use a fresh snapshot for each case. Keep the account, private streams,
execution decision and observed command checks above. Enable
`DSERVER_QUALIFY_SUDO_COMMAND` and `DSERVER_QUALIFY_SUDO_EXIT`, with
`DSERVER_QUALIFY_SINGLE_TASK` off. Stage the qualify-sudo-command action
and pin the full command line in the disposable VM's authorization rule.
Use the existing one-use service credential and protect its source from
the service. Keep the selected sudoers rule limited to argument-free
`/usr/bin/id`. Run `sh held-credentials.sh MODE` inside the VM.

| Mode | Additional build option | Fixture | Required supervisor status |
| --- | --- | --- | --- |
| sudo-exit | Neither denial option | Correct password | 80, root identity and successful child and sudo exits |
| sudo-password-denied | DSERVER_QUALIFY_SUDO_DENIAL | Wrong password | 81, one incorrect password attempt |
| sudo-policy-denied | DSERVER_QUALIFY_SUDO_POLICY_DENIAL | Correct password | 82, explicit command refusal |

Only the policy case appends ` -u` to the fixed command and the matching
host rule. Both denials require sudo exit 1, no command child, empty stdout,
the exact diagnostic after the prompt and EOF on both streams. The client
requests startup only and still exits 1. The supervisor reports the fixture
result to the manager. With no mode the script still requires status 76.
