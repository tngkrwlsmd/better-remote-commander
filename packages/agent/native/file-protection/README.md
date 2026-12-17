# Native file protection — isolated proof of concept

This directory contains development native protection components. Linux has an explicit protected control mode and a managed service layout; the Windows driver is still a disposable fixture. Nothing is enabled by default.
Neither backend is a finished security boundary.

## Linux

The eBPF LSM hooks check the actual kernel filesystem objects and access operations
for the selected cgroup. The fixture loader populates identity, parent/name and
ancestor protection maps before launching the test process. It does not inspect
command strings. Unscoped processes are unaffected.

Run from a dedicated development checkout with clang BPF target, C compiler,
libbpf >= 1.6 (static library), libelf, zlib, QEMU, cpio and gzip. The script
uses local system binaries, shared libraries and the system Python standard
library. The development CI runs the guest on Ubuntu and builds the Windows
callback and event test on Windows; neither job deploys to a user machine. Supply an x86-64 kernel
with BTF, BPF LSM and cgroups. No host LSM attachment takes place.

```sh
BRC_TEST_KERNEL=/path/to/bzImage \
BRC_TEST_LIBBPF=/path/to/libbpf.a \
sh packages/agent/native/file-protection/linux/test-guest.sh
```

After building the development workspace, optionally set
`BRC_TEST_AGENT_ROOT="$PWD"` to exercise the original compiled BRC dispatcher,
shell/direct execution, file tools, Git and background jobs inside that same
diskless, networkless guest. The script stages only development runtime files.

The guest now runs a real, isolated relay and agent on guest-only loopback,
authenticates an owner, browses synthetic files, creates draft rules using the
actual web routes over HTTP and WebSocket, disconnects the agent, then reloads
and compiles the persisted policy into bounded inode and parent/name map entries.
The actual kernel and BRC tool tests use those rules. The Linux file-receive
hook also checks descriptors passed over Unix sockets against the receiver's
policy; real SCM_RIGHTS tests check that protected descriptors are refused
while ordinary descriptors remain usable. The guest additionally exercises actual
inherited-handle vectored I/O, sendfile, splice, Linux legacy AIO and mprotect
with paired protected and ordinary files. The guest also tests direct and registered io_uring descriptors for read/write,
with both default and forced asynchronous submission. SQPOLL, cross-principal
ring delegation and arbitrary device-specific I/O are not certified. This verifies the complete
fixture data path, not a production policy activation controller. It rejects unsupported objects, mount boundaries, changed
identities and capacity overflows; it indexes all existing regular descendants for restricted read/write/delete rights,
including objects that acquire another hardlink after compilation. The experimental regular-file tracker checks actual link and rename operations
against each active generation and retains monotonic identity rights for new
aliases. The ancestry traversal uses a bounded BPF callback to limit verifier
state growth. Directory moves and uncertain classification suspend the affected
generation rather than denying ordinary owner mutations. This does not certify
concurrent replacement, pre-existing mappings, inode reuse or all dynamic changes. The compiler
also checks the actual Linux mount table before and after compilation and rejects
nested or ancestor mount points, including same-device bind mounts; the isolated
guest tests a real bind mount with a space in its name and normal compilation
after unmounting. The compiler bounds parallel metadata requests to 32 and checks directory
identity/change timestamps during traversal and after enumeration. This detects
observed namespace changes but is not an atomic filesystem snapshot. It does not
prevent changes after publication, including new mounts. Linux
invokes the inode rename hook in both directions for exchange; the guest checks
that an exchange cannot reveal a read-protected destination while an ordinary
overwrite still requires only destination write/delete permissions.

The isolated supervisor now transfers only synthetic fixture data to a separate
non-root worker identity before launch. The worker sets no-new-privileges and
is tested for inability to regain root, access supervisor policy files, migrate
to the root cgroup or signal its supervisor. Concurrent descendants exercise
ordinary and denied file I/O. This does not yet implement the production
privileged-operation broker, namespace confinement or complete worker isolation.

The guest lifecycle test drains a cgroup with a live mapped-file holder and
its descendant before tightening the policy, then starts a new worker. The
new worker and a restarted worker must see the restriction. It verifies that
no processes remain in the old generation and that unscoped access is intact.
This intentionally interrupts active work rather than claiming to revoke live
mapped pages. The guest additionally stages two full persisted policy snapshots under distinct
kernel map generations, tests failed staging rollback, rejects publication
while mapped workers remain alive, drains the cgroup, and commits the new
generation with one map update. Stale admission and publication are rejected,
and the old generation is removed. A reusable native controller component now serializes admission and policy
transactions with an exclusive root-owned state lock. It syncs a durable intent
before staging, drains mapped workers before publication, and reconciles the
active generation against the intent after controller process death. CI tests
partial staging, fully staged but unpublished policy, and published-but-not-
committed recovery using real kernel maps. This assumes exclusive trusted map
ownership and does not yet establish boot recovery, an always-on service or a
privileged-operation broker. The controller persists an exact ordered manifest
of all expected inode/name keys and deny masks before staging. Recovery and
admission compare actual kernel entries, not just counts. Missing manifests,
changed masks and substituted keys reject admission; an admission integrity
failure drains the managed scope. The fixture tests these fault cases against
real BPF maps. This does not authenticate state against a compromised root.
The reusable native worker launcher admits a gated child under the controller
lock, closes inherited descriptors except explicit stdio, clears capabilities,
drops to a dedicated UID/GID with no-new-privileges, and execs a trusted entry
point with an explicit environment. Before dropping identity it also creates
a private mount namespace, without changing the supervisor's mount topology.
The guest performs a real owner bind mount after admission, checks that the
worker sees its original topology and retains read restrictions, then removes
the mount. This does not eliminate a race between compilation and namespace
creation. The worker also installs an inherited seccomp namespace policy after
identity drop: new user/mount and other namespaces, joining a namespace, and
mount mutation are denied. The isolated guest uses real syscalls to check
refusal and normal descendant execution; the original BRC dispatcher and
background jobs run under the same filter. This is a namespace-confinement
primitive, not a general seccomp sandbox. It is limited to native 64-bit x86
and arm; 32-bit or x32 executables and programs requiring clone3 or new
namespaces are not supported by this worker. The caller must supply an immutable executable
and trusted configuration; this is not yet a deployed worker service.
A separate root-local controller executable provisions a new engine in an
empty, trusted bpffs directory, opens pinned maps and checks every expected
LSM link and its map IDs before apply/status/run. It refuses to overwrite
existing pins or retire an engine containing policies, retains actual link
references for the worker lifetime, and supports draining even with missing
pins. The isolated guest verifies provisioning, refusal cases, worker access,
pin loss, retirement and reprovisioning. The running native supervisor now
periodically checks exact pinned map/link identities and committed manifest
contents, retains link references through draining, and handles SIGTERM/SIGINT
by draining the managed scope. The guest injects pin loss and map corruption
without an external status command and checks termination of the worker and
its descendants. This is periodic health detection, not protection against a
hostile root or an uncatchable supervisor death. Root-local control-plane audit
records persist across retirement and reprovisioning, with one previous and one
current 1 MiB journal. Entries include fixed operation metadata only; unsafe or
unwritable audit storage blocks ordinary lifecycle admission, while safety drain
and recovery remain available. The guest tests actual persistence, rotation,
unsafe log refusal, and health-failure records. A separate kernel ring buffer now records actual scoped BRC file-access
decisions, including operation, rights, result, monotonic time, generation,
cgroup and available inode/device identity. The trusted supervisor collects the
fixed 48-byte records into root-only bounded access.log/access.old journals;
operation zero records the cumulative ring-buffer loss count in the inode
field. The isolated guest verifies actual allowed and denied decisions persist
after engine retirement. No file contents, names, or command strings are
collected. Only decisions made by these hooks are covered; ring overflow,
rotation and interruption prevent claiming a lossless audit. An explicit broker snapshot export after
worker drain now feeds an opt-in relay endpoint using the existing device
bearer credential. The central database retains one bounded snapshot per
device, accessible only to the registered owner. The guest checks real kernel
allow/deny records, unauthenticated and malformed upload rejection, owner
retrieval and repeated replacement. No default collection or transmission is
enabled. A successful explicit drain now waits for the previous supervisor's lifetime
lock after releasing the transaction lock, so audit flush and worker teardown
are complete before a subsequent launch or snapshot. The guest verifies both
locks are released after draining and immediately exports actual records.
This is not a continuously streamed or lossless audit archive. This is a local lifecycle primitive,
not a boot installer; a crash leaving incomplete pins requires inspection.
A separate root-local Unix socket broker now accepts only a fixed control UID
and a different worker UID. It supports a fixed set of native lifecycle calls,
passes bounded policy data through sealed anonymous descriptors, and uses only
root-selected worker binaries and entry points. No peer may request arbitrary
privileged execution. The isolated guest runs a genuinely non-root control
client and the original BRC dispatcher, checks denied and allowed reads,
rejects an unauthorized peer and malformed operations, and tests shutdown and
cleanup. The reusable broker session now connects the actual relay and web policy editor
from a non-root control process to the separate protected worker, with persisted
policy recovery after session restart, serialized mutation, and closed admission
on shutdown. The guest verifies this full path. The broker-connected relay also runs a five-minute bounded endurance test with
repeated web policy generation changes, paired allowed/denied reads, idle
periods, integrity checks, and normal shutdown. This is still not the installed
agent or boot service. The broker serializes its entire lifetime with a root-owned
lock held across controller requests, rejects a second instance, checks trusted
path ancestry, and recovers the dedicated scope before opening its socket. A
real guest crash/restart test kills the broker while a worker descendant is
running and verifies the old scope is empty and the policy remains committed.
This is not continuous enforcement during an uncatchable broker outage.
The broker accepts an optional root-trusted BPF image for first startup:
it provisions only an empty pin directory using the existing controller,
rejects unknown state and partial pins without deleting them, and acquires
an additional lifetime lock in the state directory so another socket cannot
bypass exclusive ownership. The diskless guest verifies the real first
provisioning, refusal, restart and cleanup. This is a service startup
primitive, not a systemd installer or machine-boot integration.
The live guest test keeps the authenticated relay connection open while web
add/update/remove requests compile and activate new generations, drain and
replace the persistent unprivileged BRC dispatcher, and exercise actual file
and shell access via the relay. Its injectable policy manager is a test
adapter, not a default production activation switch. Boot provisioning,
namespace/service isolation and dynamic identity tracking remain required.
The reusable transition gate rejects concurrent mutations, closes admission before
persisting a policy, rejects stale health checks after a generation switch, and
keeps admission closed when activation or health verification fails. Unit tests
cover transition races; the isolated guest additionally exercises conflicting
owner updates and real kernel-enforced worker access. This is not a deployed
service or a complete namespace race solution.
The recovery fixture also pins the LSM links and maps in guest-only bpffs,
closes the controller handles, verifies protection is retained, reopens the
maps and updates the drained scope. It cleans all pins at the end. A paired
non-root microbenchmark measures 5,000 file opens/reads per sample, three
samples per mode. Its coarse regression guard is not a production SLA.
The inode map permits 262,144 entries with lazy allocation; each compiled
plan is bounded to 120,000 inode keys and 8,192 name keys. This leaves room
for staging two large generations but does not guarantee capacity across
arbitrary numbers of scopes. The controller uses buffered manifest I/O and
avoids allocating a removal buffer for count-only scans. The guest creates
100,000 synthetic files, compiles and replaces two real policies, runs eight
concurrent processes with 16,000 file operations per sample, checks safe
compiler rejection above the plan limit, and removes the rule. The large
compile uses the local controller test, not the existing short web request;
production scheduling and a real-disk performance SLA remain unverified.

Remaining: production policy controller and atomic dynamic policy compiler, protected worker lifecycle and
privilege separation, atomic activation and recovery, dynamic descendant and
alias indexing, mount/namespace and cross-filesystem semantics, inode reuse,
concurrent replacement, already-mapped pages, special I/O paths, service
delegation and Windows/WSL cross-boundary access. The fixture is not a test of
a hostile root process trying to disable enforcement.

## Windows

The event classifier and pre-operation callback adapter compile against WDK
10.0.26100.0 headers (NuGet WDK/SDK package version 10.0.26100.6584). On a
case-sensitive host, clang-cl requires a case-insensitive VFS overlay for the
SDK headers. The adapter is only a COFF object, not an installable driver.
The freestanding event-test executable tests classifications and decisions
in Windows user mode; it does not intercept real filesystem requests.
The native NTFS identity helper uses a volume serial and 128-bit file ID from
an actual open handle. CI checks real hardlinks, renames with a retained handle,
replacement at the original name, and directory junctions. The helper is
user-mode only and is not yet connected to the minifilter resolver.
The WDK scope component adds process-object reference tracking, actual creator
inheritance, capacity rejection, drain-before-stop and a passive-level opened
file ID query. CI compiles the component and tests the shared table in user
mode. A separate CI-only signed fixture minifilter is built and loaded on the
already test-signing-enabled disposable Windows runner. It checks actual
pre-create file paths for synthetic protected objects and children of a gated
launcher. Unknown process attribution and failed normalized-name resolution
fail closed rather than being treated as ordinary access. The fixture compiles actual authenticated web drafts into a bounded
immutable plan and exercises independent rights and the BRC dispatcher.
It never runs on user devices. This test intentionally does not claim
complete object/alias resolution, paging, policy change, or production signing.
The fixture also checks actual set-information requests for rename, link,
delete and selected metadata operations, including destination rights and
protected descendants. The isolated fixture now also compiles actual 128-bit NTFS IDs and volume serials
for existing selected files and descendants, queries existing objects with a
non-destructive attribute open below the filter, and checks opened object IDs
for selected metadata operations. It exercises hardlinks, aliases made after
compilation, owner renames and replacement paths. The pre-create probes are bounded to the synthetic root. A non-destructive
FILE_OPEN on the fixture volume is additionally rechecked by its actual opened
file ID in post-create, before returning the handle. The guest fixture creates
hardlinks outside the registered root to verify protected alias refusal and
ordinary alias access. Existing-target destructive creates on the selected volume now also probe
actual object IDs before modifying data; non-destructive open-or-create
checks the ID before delivering an existing handle. Opened-object non-paging
I/O and set-information checks include aliases outside the fixture root on
the selected volume. The isolated tests cover protected alias truncation,
overwrite, delete-on-close, deletion, rename and inherited-handle I/O,
along with ordinary alias access and rename. Post-create cancellation cannot
undo a destructive open or metadata modification, and a pre-create probe is
not atomic with the filesystem mutation. These tests do not certify a
production-wide race-safe resolver. Unsupported
information classes, name tunneling and concurrent namespace changes remain
outside its certified coverage.
The fixture additionally checks non-paging read/write requests against actual
opened objects, including synchronous and overlapped I/O on synthetic handles
opened by the trusted launcher before admission. Newly created stream handles
are distinguished from reopened existing files. Paging and inherited section
objects are not claimed to be enforced by these callbacks. A separate native
worker launcher creates a restricted LUA token, uses an explicit handle list
and environment, and assigns a suspended child to a kill-on-close job before
resuming it. The kernel fixture exercises ordinary mapped-file access, denial
of a protected open, non-inheritance of a protected file and section handle,
and draining a live descendant. Additional restricted-worker tests verify
read-only section/view access, denial of writable sections/views from read-only
handles, and ordinary dirty-page flush and subsequent file readback. They do
not imply that the filter can attribute arbitrary system paging requests.
Object Manager callbacks now remove documented mutating process/thread
handle rights when a scoped worker targets the enrolled trusted launcher,
including attempts to acquire duplicate-handle rights. The kernel fixture
checks ordinary query/self-duplication and denial of launcher-handle
duplication. These callbacks do not restrict all ordinary processes or
remove undocumented rights. A restricted token is not a separate account;
external handle duplication, service delegation and paging attribution still
require stronger production isolation.
A trusted
launcher, protected callback lifetime, async/paging attribution and a race-safe
pre-create resolver still need to be integrated.

Remaining: trusted process attribution, race-safe identity and target-name
resolution, minifilter registration and lifetime management, paging and
section synchronization semantics, driver signing, and isolated Windows kernel
tests. Do not register the callback until these are implemented and verified.

## WSL2

The disposable Windows CI runner imports a hash-pinned Ubuntu root filesystem
as WSL2, checks the running kernel and enabled BPF LSM, and exercises actual
scoped Linux file opens and actual positional read/write operations on both
DrvFS and native Linux files. Inherited handles opened before admission and
hardlinks created after policy activation are checked with the same rights.
It also checks paired unscoped access, bidirectional Windows/Linux file access and
removal of the temporary distribution. Every host command and network/UNC
stage has a bounded timeout; a failed prerequisite fails the workflow rather
than substituting WSL1 or a simulation. Windows-origin scoped access to WSL
UNC paths and cross-boundary process attribution are not certified.

## Activation

The installed Agent CLI now has an explicit local development control mode,
`--native-file-protection-socket <absolute-socket> --non-interactive`.
It requires Linux, a dedicated non-root control UID, a private control home,
a root-controlled broker socket directory, and util-linux flock. The worker
entry is the packaged dist/native-protection-worker.js, selected by the trusted
native broker, with its own UID and home. The control process holds an advisory
kernel lock until drain, persists version 3 (native-required) before connecting,
and never dispatches a tool locally if the native worker is unavailable.
Ordinary CLI startup, ordinary service registration and policy mutation are refused
with that saved state,
including when the rule list is empty. The live UI distinguishes an activated
native generation from drafts. Direct relay plugin administration is refused
rather than running outside the protected worker. Relay cancellation and
deadline context are passed into the worker; foreground calls, known active jobs, and command sessions block ordinary owner
policy changes atomically with admission. The isolated guest exercises the
actual CLI, duplicate-control refusal, policy application, cancellation,
graceful stop, ordinary-start refusal, and restart with committed restrictions.
This is an explicit development activation path, not default deployment:
the root broker and account/filesystem permissions must still be provisioned
and verified. Use an exclusive control account with no earlier ordinary Agent or
outstanding remote processes; activating a new CLI does not revoke an older
already-running unrelated process. Service installation, rollback and failure modes
outside the isolated test remain uncertified. Native-required policy data must
not be downgraded or deleted to start a legacy Agent.

Without the explicit native control mode, new saved restrictions remain
drafts; old restrictive policies cannot silently become active or unenforced.
Existing BRC commands are not translated or filtered by this feature. The obsolete
user-space path and opened-handle policy evaluator has been removed from the agent
runtime. The policy-model tests cover persistence, identity and management;
actual allow/deny behavior is exercised in the isolated native kernel tests.
The compiler's real directory-mutation regression verifies that observed changes
invalidate a candidate and that a stable retry succeeds.

## CI scope

The native prototype workflow must pass independently of the existing full BRC
CI. Its Linux job loads LSM hooks only in a diskless guest and checks the real
BRC dispatcher. Its Windows job builds the WDK callback, loads a signed fixture on a disposable
Windows runner, and checks actual selected filesystem requests. The separate WSL2
job checks actual DrvFS and Linux-native access from scoped Linux processes. A successful run does not establish production
readiness: the web-to-native controller, privileged worker isolation, complete
Windows driver, WSL shared-file enforcement, concurrent policy activation,
recovery and performance tests remain required.

## Managed Linux service development

The offline local administrator tool `linux/managed-service.py` provides a
separate release manifest, root broker and unprivileged control service.
The administrator must first provision dedicated control/worker accounts,
root-owned release files and the durable parent directories. The generated
systemd units use actual readiness notifications, not process creation:
the broker reports readiness after pinned-map recovery and socket listen;
the control service reports readiness after a native policy generation is
activated. Runtime state is kept under one dedicated tmpfs /run directory
and a dedicated root-managed cgroup, so same-boot service restarts reuse the
verified engine while a fresh boot provisions new kernel maps. Saved v3
rules and pairing remain in the private control home; they are never
downgraded or copied to the worker. No service is installed by the render
command. No credentials are written into unit files.

The root-selected JSON config has version 1 and fields `release` (a sealed
root-owned package tree containing bin/brc-broker, bin/brc-controller,
bin/protection.bpf.o), `agent` (the package directory within that tree),
`node` (canonical trusted Node executable), numeric `control_uid`,
`control_gid`, `worker_uid`, `worker_gid`, and absolute dedicated paths
`control_home`, `worker_home`, `socket_dir`, `state`, `scope`, `pins`,
`audit_root`. The latter runtime paths must be dedicated /run, bpffs and
unified cgroup locations. The service refuses mixed identities, writable
release files, escaped symlinks/hardlinks, mismatched boot/image identities
and unrecognized state. It does not modify the ordinary BRC service or
the user's existing file ownership/ACLs. The control and worker accounts
need explicitly authorized access to the intended shared files.

Local operations: `seal --release <release>`, `--config <file> verify`,
`--config <file> render --output <staging-directory>`, and an explicit
same-kernel-image `--config <file> switch --candidate <new-config>`.
The switch drains and verifies the old scope, requires systemd service
readiness, and restores the previous verified protected configuration if
the candidate fails. A different BPF image is refused during the same boot;
a fresh boot and separately approved service rollout are required. The
unit files and account/permission layout still require real systemd boot
and update validation; the diskless guest exercises the actual managed
broker readiness, restart, fresh engine and durable audit rather than
claiming a physical reboot or production installation.

The persistent audit directory is separate from ephemeral controller intent.
Each boot retains current/previous logs plus 16 bounded 1 MiB archives per
stream, with at most eight recognized boot directories (up to 288 MiB of
log files, excluding small metadata and filesystem overhead). Unknown
files or directories are preserved and rejected, not deleted. The existing
central snapshot protocol still exports only the two newest access logs
for the current boot after drain. Rotation and ring loss remain explicit
limits; this is not a lossless remote archive.

A Linux compiled generation now rechecks observed directory, root identity
and mount snapshots after staging and before worker admission. Final owner
unlink of an indexed protected identity, or retirement of an indexed
directory, invalidates that generation instead of allowing possible inode
reuse to be mistaken for a verified identity. Owner operations are not
blocked. This remains a conservative detected-change guard, not atomic
filesystem snapshot isolation or arbitrary live mapping revocation.

The Windows fixture also intercepts selected metadata and user filesystem
control requests on actual opened objects, including zero-data and
compression queries on inherited protected/ordinary handles. Microsoft
does not specify section-synchronization callbacks as a general access
denial mechanism; the explicit restricted job/handle boundary remains
necessary. The release acceptance script verifies a separately approved,
Microsoft-signed catalog package and rejects the known fixture contract;
it never signs or installs the driver. An actual production driver,
Microsoft Hardware Developer Program submission, registered minifilter
altitude and release qualification remain necessary.

The WSL workflow additionally exercises access under a distinct local
Windows account, including ordinary NTFS access and refusal of the
original user's WSL distribution. This is an account isolation boundary,
not selective Windows-origin UNC enforcement. The Linux scoped worker
remains the verified path for selective DrvFS and native Linux file access.
