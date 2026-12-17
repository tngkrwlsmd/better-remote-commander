#!/usr/bin/env python3
"""Local Linux service lifecycle for the protected BRC agent.
Only trusted local administrators provision or change services. No network,
package download, credential migration, or unprotected fallback.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid

VERSION = 1
MAX_BOOTS = 8
PATH_RE = re.compile(r"/[A-Za-z0-9_./-]+")
BOOT_RE = re.compile(r"boot-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
AUDIT_RE = re.compile(r"(?:access|audit)\.(?:log|old|lock|0[1-9]|1[0-6])")
FIELDS = {"version", "release", "agent", "node", "control_uid", "control_gid",
          "worker_uid", "worker_gid", "control_home", "worker_home",
          "socket_dir", "state", "scope", "pins", "audit_root"}
BROKER = "brc-native-broker.service"
AGENT = "brc-native-agent.service"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def root_only():
    require(os.getuid() == os.geteuid() == 0, "local root administrator required")


def path_value(value):
    require(isinstance(value, str) and PATH_RE.fullmatch(value) and
            str(Path(value)) == value and ".." not in Path(value).parts and
            "." not in value.split("/"), "unsafe absolute path")
    return Path(value)


def secure(path, kind="dir", uid=0, private=False):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            f"noncanonical path: {path}")
    for ancestor in path.parents:
        s = ancestor.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid in (0, uid) and not s.st_mode & 0o022,
                f"untrusted ancestor: {ancestor}")
    s = path.lstat()
    valid = stat.S_ISDIR(s.st_mode) if kind == "dir" else stat.S_ISREG(s.st_mode) and s.st_nlink == 1
    require(valid and s.st_uid == uid and not s.st_mode & (0o077 if private else 0o022),
            f"untrusted {kind}: {path}")
    return s


def directory(path, mode, uid=0, gid=0):
    """Create only a missing leaf, never chmod/chown a pre-existing path."""
    secure(path.parent)
    try:
        path.mkdir(mode=mode)
    except FileExistsError:
        pass
    else:
        os.chown(path, uid, gid)
        os.chmod(path, mode)
    s = secure(path, uid=uid, private=(mode == 0o700))
    require(stat.S_IMODE(s.st_mode) == mode and s.st_gid == gid,
            f"incorrect directory permissions: {path}")


def atomic_write(path, data, mode=0o644):
    secure(path.parent)
    if path.exists() or path.is_symlink():
        secure(path, "file")
    fd, temp = tempfile.mkstemp(prefix=".brc-native-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        d = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(d)
        finally:
            os.close(d)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def read_config(path):
    secure(path, "file")
    require(path.stat().st_size <= 16384, "configuration too large")
    cfg = json.loads(path.read_text(encoding="utf-8"))
    require(isinstance(cfg, dict) and set(cfg) == FIELDS and cfg["version"] == VERSION,
            "invalid service configuration")
    for field in FIELDS - {"version", "control_uid", "control_gid", "worker_uid", "worker_gid"}:
        cfg[field] = path_value(cfg[field])
    for field in ("control_uid", "control_gid", "worker_uid", "worker_gid"):
        v = cfg[field]
        require(type(v) is int and 0 < v < 2**31, "invalid dedicated account")
    require(cfg["control_uid"] != cfg["worker_uid"] and cfg["control_gid"] != cfg["worker_gid"],
            "worker and control identities must be distinct")
    require(cfg["agent"].is_relative_to(cfg["release"]) and cfg["agent"] != cfg["release"],
            "agent package must be inside the release")
    dirs = [cfg[k] for k in ("control_home", "worker_home", "socket_dir", "state", "scope", "pins", "audit_root", "release")]
    require(len(set(dirs)) == len(dirs) and
            all(not a.is_relative_to(b) for a in dirs for b in dirs if a != b),
            "service directories must be independent")
    require(str(cfg["state"]).startswith("/run/") and str(cfg["socket_dir"]).startswith("/run/") and
            str(cfg["scope"]).startswith("/sys/fs/cgroup/") and str(cfg["pins"]).startswith("/sys/fs/bpf/"),
            "engine state, socket, cgroup and pins must be in dedicated runtime locations")
    require(cfg["state"].parent == cfg["socket_dir"].parent and
            cfg["state"].parent.parent == Path("/run"), "runtime paths must share one dedicated /run directory")
    require(cfg["scope"].parent == Path("/sys/fs/cgroup") and cfg["scope"].name.startswith("brc-"),
            "use an exclusive root-managed cgroup that survives service restarts")
    require(len(os.fsencode(cfg["socket_dir"] / "control.sock")) < 108, "socket path too long")
    return cfg


def digest_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def release_tree(root):
    """Every directory, regular file and internal symlink is covered.
    pnpm may use internal symlinks; no link may escape the immutable tree.
    """
    secure(root)
    result = {}
    for directory_path, subs, files in os.walk(root, followlinks=False):
        for name in sorted(subs + files):
            p = Path(directory_path) / name
            rel = str(p.relative_to(root))
            if rel == "release-manifest.json":
                continue
            s = p.lstat()
            require(s.st_uid == 0, f"non-root release entry: {rel}")
            if stat.S_ISLNK(s.st_mode):
                target = p.resolve(strict=False)
                require(target.is_relative_to(root), f"external release link: {rel}")
                result[rel] = ["link", os.readlink(p)]
            else:
                require(not s.st_mode & 0o022 and not s.st_mode & 0o6000,
                        f"writable or privileged release entry: {rel}")
                if stat.S_ISDIR(s.st_mode):
                    result[rel] = ["dir", stat.S_IMODE(s.st_mode)]
                elif stat.S_ISREG(s.st_mode):
                    # Internal package hardlinks are permitted only if every
                    # name of that inode is in the verified release.
                    result[rel] = ["file", stat.S_IMODE(s.st_mode), digest_file(p), s.st_dev, s.st_ino, s.st_nlink]
                else:
                    raise ValueError(f"unsupported release entry: {rel}")
    links = {}
    for v in result.values():
        if v[0] == "file":
            key = (v[3], v[4])
            links[key] = links.get(key, 0) + 1
    for rel, v in result.items():
        if v[0] == "file":
            require(links[(v[3], v[4])] == v[5], f"external release hardlink: {rel}")
            result[rel] = v[:3]
    return result


def seal(root):
    root_only()
    path = root / "release-manifest.json"
    require(not path.exists() and not path.is_symlink(), "release already sealed")
    atomic_write(path, json.dumps({"version": VERSION, "files": release_tree(root)},
                                  sort_keys=True, separators=(",", ":")).encode() + b"\n", 0o644)


def verify(cfg, full=True):
    root = cfg["release"]
    manifest = root / "release-manifest.json"
    secure(manifest, "file")
    require(manifest.stat().st_size <= 64 * 1024 * 1024, "release manifest too large")
    doc = json.loads(manifest.read_text(encoding="utf-8"))
    require(doc.get("version") == VERSION and isinstance(doc.get("files"), dict), "invalid release manifest")
    if full:
        require(doc["files"] == release_tree(root), "release contents drifted")
    for p in (root / "bin/brc-broker", root / "bin/brc-controller",
              root / "bin/protection.bpf.o", cfg["agent"] / "dist/cli.js",
              cfg["agent"] / "dist/native-protection-worker.js"):
        secure(p, "file")
        v = doc["files"].get(str(p.relative_to(root)))
        require(isinstance(v, list) and len(v) == 3 and v[0] == "file" and v[2] == digest_file(p),
                f"release component is not verified: {p.name}")
    secure(cfg["node"], "file")
    require(os.access(cfg["node"], os.X_OK), "trusted Node runtime unavailable")
    return doc


def boot_id():
    return str(uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))


def audit_boot(root):
    directory(root, 0o700)
    current = root / ("boot-" + boot_id())
    directory(current, 0o700)
    marker = current / "boot.id"
    if not marker.exists():
        atomic_write(marker, (current.name + "\n").encode(), 0o600)
    valid = []
    for p in root.iterdir():
        require(BOOT_RE.fullmatch(p.name), "unrecognized audit history; preserve and inspect")
        secure(p, private=True)
        m = p / "boot.id"
        secure(m, "file", private=True)
        require(m.read_text() == p.name + "\n", "unexpected audit boot identity")
        for f in p.iterdir():
            if f == m:
                continue
            require(AUDIT_RE.fullmatch(f.name), "unrecognized audit file; preserve and inspect")
            s = secure(f, "file", private=True)
            require(s.st_size <= 1024 * 1024 and (not f.name.endswith(".lock") or s.st_size == 0),
                    "invalid audit history size")
        valid.append((m.stat().st_mtime_ns, p))
    # Exclude the current boot from pruning; never delete arbitrary data.
    older = sorted((t, p) for t, p in valid if p != current)
    for _, old in older[:max(0, len(valid) - MAX_BOOTS)]:
        for f in old.iterdir():
            f.unlink()
        old.rmdir()
    d = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(d)
    finally:
        os.close(d)
    return current


def mount_type(path):
    # Mountinfo escapes space/tab/newline/backslash. The validated service
    # path alphabet excludes all of those. Select the deepest actual mount.
    candidates = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        a, b = line.split(" - ", 1)
        mount = a.split()[4]
        if str(path) == mount or str(path).startswith(mount.rstrip("/") + "/"):
            candidates.append((len(mount), b.split()[0]))
    return max(candidates, default=(0, ""))[1]


def prepare(cfg):
    root_only()
    verify(cfg)
    require(mount_type(cfg["state"]) == "tmpfs" and mount_type(cfg["socket_dir"]) == "tmpfs",
            "runtime state and socket require tmpfs /run")
    require(mount_type(cfg["pins"]) == "bpf" and mount_type(cfg["scope"]) == "cgroup2",
            "BPF filesystem and unified cgroup mount are required")
    # Distinct dedicated UIDs must not be reused for the trusted controller.
    secure(cfg["state"].parent)
    directory(cfg["control_home"], 0o700, cfg["control_uid"], cfg["control_gid"])
    directory(cfg["worker_home"], 0o700, cfg["worker_uid"], cfg["worker_gid"])
    directory(cfg["socket_dir"], 0o711)
    directory(cfg["state"], 0o700)
    directory(cfg["scope"], 0o755)
    directory(cfg["pins"], 0o700)
    # Pin identity across service restarts within one boot. A kernel-image
    # update cannot silently adopt old pins; stage it for the next boot.
    image_id = digest_file(cfg["release"] / "bin/protection.bpf.o")
    state_marker = cfg["state"].parent / "engine-image"
    if state_marker.exists() or state_marker.is_symlink():
        secure(state_marker, "file", private=True)
        require(state_marker.read_text() == boot_id() + " " + image_id + "\n",
                "kernel image changed within this boot; protected service stays stopped")
    else:
        require(not any(cfg["pins"].iterdir()) and not any(cfg["state"].iterdir()),
                "existing engine state has no verified boot identity")
        atomic_write(state_marker, (boot_id() + " " + image_id + "\n").encode(), 0o600)
    return audit_boot(cfg["audit_root"])


def start_broker(cfg):
    audit = prepare(cfg)
    r = cfg["release"]
    executable = r / "bin/brc-broker"
    args = [executable, cfg["socket_dir"], r / "bin/brc-controller", cfg["pins"], cfg["state"],
            cfg["scope"], str(cfg["control_uid"]), str(cfg["worker_uid"]), str(cfg["worker_gid"]),
            cfg["node"], cfg["worker_home"], cfg["agent"] / "dist/native-protection-worker.js",
            r / "bin/protection.bpf.o", audit]
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    if os.environ.get("NOTIFY_SOCKET"):
        env["NOTIFY_SOCKET"] = os.environ["NOTIFY_SOCKET"]
    os.execve(executable, list(map(str, args)), env)


def start_control(cfg):
    require(os.getuid() == os.geteuid() == cfg["control_uid"] and
            os.getgid() == os.getegid() == cfg["control_gid"], "incorrect control service account")
    verify(cfg, full=False)
    secure(cfg["control_home"], uid=cfg["control_uid"], private=True)
    args = [cfg["node"], cfg["agent"] / "dist/cli.js", "--native-file-protection-socket",
            cfg["socket_dir"] / "control.sock", "--non-interactive", "--no-browser", "--no-plugins"]
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": str(cfg["control_home"]),
           "BRC_HOME": str(cfg["control_home"]), "BRC_PLUGINS": "none"}
    if os.environ.get("NOTIFY_SOCKET"):
        env["NOTIFY_SOCKET"] = os.environ["NOTIFY_SOCKET"]
    os.execve(cfg["node"], list(map(str, args)), env)


def units(cfg, config_path, launcher):
    # Strict path_value grammar protects systemd parsing, percent expansion
    # and argument quoting; these are fixed local paths, no credentials.
    command = f"/usr/bin/python3 {launcher} --config {config_path}"
    runtime = cfg["state"].parent.name
    return {
        BROKER: f"""[Unit]
Description=BRC native protection broker
After=local-fs.target
Wants={AGENT}
RequiresMountsFor=/sys/fs/bpf /sys/fs/cgroup

[Service]
Type=notify
NotifyAccess=main
ExecStart={command} broker
Restart=on-failure
RestartSec=5s
KillMode=mixed
TimeoutStartSec=180s
TimeoutStopSec=150s
RuntimeDirectory={runtime}
RuntimeDirectoryMode=0711
RuntimeDirectoryPreserve=yes
UMask=0077

[Install]
WantedBy=multi-user.target
""",
        AGENT: f"""[Unit]
Description=BRC protected control agent
Requires={BROKER}
After={BROKER} network-online.target
BindsTo={BROKER}
PartOf={BROKER}

[Service]
Type=notify
NotifyAccess=all
User={cfg["control_uid"]}
Group={cfg["control_gid"]}
ExecStart={command} control
Restart=on-failure
RestartSec=5s
TimeoutStartSec=180s
TimeoutStopSec=150s
NoNewPrivileges=yes
UMask=0077

[Install]
WantedBy=multi-user.target
"""
    }


def render(cfg, config, launcher, out):
    root_only()
    secure(out)
    for name, content in units(cfg, config, launcher).items():
        target = out / name
        if target.exists():
            secure(target, "file")
            require(target.read_bytes() == content.encode(), "existing unit differs; use explicit update")
        else:
            atomic_write(target, content.encode())


def systemctl(*args):
    subprocess.run(["/usr/bin/systemctl", *args], check=True, timeout=200)


def ensure_drained(cfg):
    # Stop completes before changing release. An empty cgroup, not a
    # successful systemctl invocation alone, is required.
    if cfg["scope"].exists():
        secure(cfg["scope"])
        require("populated 0" in (cfg["scope"] / "cgroup.events").read_text().splitlines(),
                "old worker processes still exist")


def config_bytes(cfg):
    return json.dumps({k: str(v) if isinstance(v, Path) else v for k, v in cfg.items()},
                      sort_keys=True, indent=2).encode() + b"\n"


def switch_release(path, candidate, launch=systemctl):
    """Explicit, local same-engine update and rollback. No download or
    service change is performed by rendering/verification.
    Changing the pinned BPF image requires a fresh boot; never replace
    live maps or use incompatible kernel policies after a failed update.
    """
    root_only()
    old = read_config(path)
    new = read_config(candidate)
    verify(old)
    verify(new)
    require(all(old[k] == new[k] for k in FIELDS - {"release", "agent"}),
            "release switch cannot change identities or storage layout")
    require(digest_file(old["release"] / "bin/protection.bpf.o") ==
            digest_file(new["release"] / "bin/protection.bpf.o"),
            "kernel image differs; stop and stage for a fresh boot")
    if old == new:
        return
    lock_path = path.parent / "release-switch.lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        secure(lock_path, "file", private=True)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(read_config(path) == old, "configuration changed during verification")
        launch("stop", AGENT, BROKER)
        ensure_drained(old)
        # Keep the previous verified configuration even if interrupted.
        previous = path.parent / "service.previous.json"
        atomic_write(previous, config_bytes(old), 0o644)
        atomic_write(path, config_bytes(new), 0o644)
        try:
            launch("start", BROKER, AGENT)
            launch("is-active", "--quiet", BROKER)
            launch("is-active", "--quiet", AGENT)
        except (OSError, subprocess.SubprocessError, ValueError):
            launch("stop", AGENT, BROKER)
            ensure_drained(new)
            atomic_write(path, config_bytes(old), 0o644)
            launch("start", BROKER, AGENT)
            launch("is-active", "--quiet", BROKER)
            launch("is-active", "--quiet", AGENT)
            raise ValueError("candidate failed; previous protected release restarted")
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path)
    parser.add_argument("action", choices=["seal", "verify", "prepare", "broker", "control", "render", "switch"])
    parser.add_argument("--release", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--candidate", type=Path)
    args = parser.parse_args()
    if args.action == "seal":
        seal(path_value(str(args.release)))
        return
    cfg_path = path_value(str(args.config))
    cfg = read_config(cfg_path)
    if args.action == "verify":
        root_only()
        verify(cfg)
    elif args.action == "prepare":
        prepare(cfg)
    elif args.action == "broker":
        start_broker(cfg)
    elif args.action == "control":
        start_control(cfg)
    elif args.action == "render":
        render(cfg, cfg_path, path_value(str(Path(__file__).resolve())), path_value(str(args.output)))
    elif args.action == "switch":
        switch_release(cfg_path, path_value(str(args.candidate)))
    else:
        raise ValueError("unknown operation")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"BRC native service refused: {exc}", file=sys.stderr)
        sys.exit(2)
