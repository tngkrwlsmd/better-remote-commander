# Native file protection — isolated proof of concept

This directory is development-only. No production loader or installation is provided.
The web editor stores draft rules; it does not activate these native prototypes.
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
while ordinary descriptors remain usable. This verifies the complete
fixture data path, not a production policy activation controller. It rejects unsupported objects, mount boundaries, changed
identities and capacity overflows; it indexes all existing regular descendants for restricted read/write/delete rights,
including objects that acquire another hardlink after compilation. New descendant
identities created after compilation still require dynamic tracking. The compiler
also checks the actual Linux mount table before and after compilation and rejects
nested or ancestor mount points, including same-device bind mounts; the isolated
guest tests a real bind mount with a space in its name and normal compilation
after unmounting. This does not prevent mounts created after publication. Linux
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
point with an explicit environment. The guest tests it with the real BRC
dispatcher and background jobs. The caller must supply an immutable executable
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
unsafe log refusal, and health-failure records. This does not yet collect every
kernel file access or export a centralized audit stream. This is a local lifecycle primitive,
not a boot installer; a crash leaving incomplete pins requires inspection.
A separate root-local Unix socket broker now accepts only a fixed control UID
and a different worker UID. It supports a fixed set of native lifecycle calls,
passes bounded policy data through sealed anonymous descriptors, and uses only
root-selected worker binaries and entry points. No peer may request arbitrary
privileged execution. The isolated guest runs a genuinely non-root control
client and the original BRC dispatcher, checks denied and allowed reads,
rejects an unauthorized peer and malformed operations, and tests shutdown and
cleanup. This broker is not yet wired into the installed agent or boot service.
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
compilation, owner renames and replacement paths. These lookups are bounded to
the synthetic root, not a production-wide race-safe resolver. Unsupported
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
and draining a live descendant. Object Manager callbacks now remove documented mutating process/thread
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

## Activation

There is no web-to-native enforcement bridge yet. New saved restrictions are
drafts; old restrictive policies cannot silently become active or unenforced.
Existing BRC commands are not translated or filtered by this feature.

## CI scope

The native prototype workflow must pass independently of the existing full BRC
CI. Its Linux job loads LSM hooks only in a diskless guest and checks the real
BRC dispatcher. Its Windows job builds the WDK callback and runs the native
classification tests only. A successful run does not establish production
readiness: the web-to-native controller, privileged worker isolation, complete
Windows driver, WSL shared-file enforcement, concurrent policy activation,
recovery and performance tests remain required.

The draft store retains one previous revision in the same bounded policy file. The owner may restore it only if the revision and target identities match. The Linux guest restores a changed draft through the authenticated web route before compiling actual kernel rules. This is draft recovery, not production kernel rollback.

### Linux audit prototype

The kernel hooks count their actual scoped policy decisions. L1 is an allowed
read check, L2 an allowed write/create/delete check, L3 an unverified object
or scope, L4 an explicit restriction, L5 a protected-ancestor mutation denial.
These are hook-level decisions, not successful syscall counts. Only denied
or unverified decisions emit bounded records with generation, device/inode
when known, rights and decision. No command, filename or file content is
collected. Ring overflow is counted and cannot change enforcement. The guest
tests the counters, real denied object identity and absence of unscoped owner
records. A persistent production consumer and UI are not implemented.

The guest additionally tests ring saturation and an unverified scope, accounts for lost decisions without relaxing enforcement, writes one bounded atomic snapshot from actual kernel records, and opens the authenticated administrator page to verify display. The snapshot is explicitly marked as a fixture; no production collector or active-protection status is inferred from it.

The same-draft refresh compiler checks the previous immutable plan against a fresh compilation, rejects disappearing protected identities or names and observed namespace changes, and tests newly created and renamed descendants with hardlink aliases after a quiescent policy transition using the trusted native launcher. This is a controlled refresh; continuous owner/worker namespace tracking and inode reuse protection remain required.

A standalone audit consumer reads pinned kernel audit maps without changing policy. It stores a fixed-size private checkpoint, keeps the latest 100 denied records across consumer restarts in the same boot/map instance, publishes atomically, and reports previously unaccounted decisions separately from ring overflow. The guest tests real map reopen and restart. The relay no longer classifies command strings or tool arguments into risk levels. Historical classifications expire normally. The consumer output is fixture-labelled until the trusted production supervisor and read-only publication channel exist. Legacy configurable command blocking is unchanged pending a verified migration; the old host observer is not deployed or modified here.

The shared agent runtime now includes a managed policy adapter. Actual native worker admission and verified revision activation share an in-flight/transition gate. A saved-but-unverified revision suspends dispatch, and verification/transport errors invalidate admission. The independent Linux controller verifies the audit maps as well as policy maps against all attached hooks. The live web/WS fixture uses this runtime rather than a local test-only subclass. No normal agent auto-activates it until trusted provisioning is available.

The managed policy adapter now requires a trusted quiesce operation that drains the entire worker scope before persisting a policy change, not only before native publication. Admission is suspended during drain and transition. A failed activation or verification drains the scope and requires explicit reinitialization. The live fixture races policy changes and checks that the old worker exits, and a unit test proves that failed drain cannot change the persisted revision.

Linux policy compilation also rejects same-device bind mount boundaries using the real mount topology before and after compilation. A diskless guest verifies rejection while mounted and successful compilation after unmounting. This is a conservative snapshot guard, not support for policies spanning mounts or continuous namespace monitoring.

Integrated controller verifies both policy and audit map identities on provisioning and during periodic worker supervision, retaining the original link references until scope drain. The isolated guest also exercises the fixed-operation peer-authenticated broker, received-descriptor policy hook, bounded control audit rotation and Windows launcher handle isolation. The normal agent startup and production service are not yet configured to use the broker.

The development agent now has a reusable LinuxBrokerWorker adapter with trusted endpoint checks, bounded control/worker messages, serialized worker RPC and no local execution fallback. The actual non-root control peer tests managed policy initialization, policy changes, shutdown, restart from the saved revision and restore through the privileged broker and real native worker. This is not wired into the default CLI or an installed production service; those paths require complete tool/lifecycle and namespace safety validation.

The normal packaged CLI now has an explicit local managed Linux startup mode. In that mode the verified worker is required before the relay connects; remote tools cannot fall back to the control process. Startup failure is fatal, cancellation drains the scope, and clean shutdown waits for native drain. The guest starts the actual CLI, verifies rejected startup without a broker, applies a policy through the authenticated relay, checks native denial and allowed access, stops and restarts the CLI, and removes the rule. This is an opt-in isolated validation mode, not a production-ready installer. Remote plugin administration is disabled in this mode until isolated plugin lifecycle is implemented.

The integrated Linux launcher now creates a private mount namespace before dropping privileges. The x86-64 managed worker and descendants cannot create/join other namespaces, or submit io_uring or native Linux AIO operations whose kernel attribution is not verified. This is a conservative syscall boundary, not a command-name restriction or full asynchronous I/O support. The real guest binds a different directory over an existing path in the owner's namespace after admission and checks that the worker retains its original view, including normal file access and inherited syscall restrictions. The compiler also uses bounded batched stat requests and verifies observed directory timestamps and identities before returning a plan. Owner-side changes between compilation and admission, mutable underlying file objects, inode reuse and full concurrent alias tracking remain outside the proven boundary. These restrictions are only applied by the native managed launcher; ordinary agent startup and user processes are not changed.

The integrated broker now holds a lifetime lock, validates a stale socket, recovers the committed generation and drains the prior cgroup before reopening its listener. The guest additionally terminates the broker during an actual worker RPC with a descendant and verifies restart, scope drain, and retained policy. A separate bounded kernel event journal records actual allow/deny decisions with operation, monotonic timestamp, generation, cgroup and file identity, preserving the existing dashboard counters and denial snapshot. The root-only supervisor collects and rotates current/previous 1 MiB journal files, and the guest verifies actual allow and deny records persist after retirement. The two rings serve distinct detailed-journal and dashboard contracts; neither is a lossless guarantee. Durable multi-boot retention, installed service units, full namespace identity tracking, Windows paging attribution and WSL unified policy remain outside these tests.

Both native journals now retain 32 root-private, fixed-name segments (one active, 31 previous), each bounded to 1 MiB, for a combined maximum of 64 MiB excluding lock and filesystem overhead. Rotation validates every known segment before any rename, preserves fixed-slot ordering, and syncs the directory after each move. The isolated guest rotates both streams beyond the quota and checks retained order, bounded count, and refusal of an unsafe oldest slot without moving the active file. This is size-based local retention, not a fixed-day or off-host retention guarantee; interrupted rotations can leave gaps, and ring losses remain explicit.

The Windows isolated fixture now refuses explicit instance detach and tests actual explicit driver unload while a restricted worker and descendant are alive. The test then verifies that the same filter still enforces protected access and drains the job before final unload. It also tests file-backed read-only sections, refusal of writable sections through read-only handles, and persisted ordinary mapped writes. This relies on file-handle rights and isolated admission; it does not claim arbitrary inherited section protection, full paging attribution, mandatory dismount protection, production driver signing or safe live generation changes. Per Microsoft Filter Manager documentation, explicit detach can be refused via InstanceQueryTeardownCallback; explicit non-mandatory unload can be refused via FilterUnloadCallback. No denial based solely on a paging I/O requestor is added.

The crash-recovery test now has independent bounded readiness and command deadlines for slow software-emulated guests, logs an unexpected RPC completion, and requires actual disconnect rather than accepting a socket timeout as a successful crash. Archive validation remains mandatory at collector initialization and before rotation; the hot append path checks the active/previous files rather than scanning all 32 slots on each batch. The extended deadlines are a fixture correction, not a production recovery guarantee.

A native drain now releases the transaction lock after killing the previous scope, then waits for the previous supervisor's lifetime lock and rechecks scope emptiness. This closes the race between an empty cgroup and supervisor/audit finalization, without waiting for the supervisor while holding its required transaction lock. The isolated guest tests immediate next admission after the barrier. The Windows fixture records aggregate name-resolution and identity-probe failures in its own temporary service key on unload, to diagnose intermittent ordinary opens without weakening fail-closed decisions.
