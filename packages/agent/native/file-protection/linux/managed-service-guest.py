"""Actual boot-layout, readiness, durable audit and fresh-engine test in QEMU.
No host service is installed. The test runner already owns the guest kernel.
"""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys

spec = importlib.util.spec_from_file_location("managed", "/brc-managed-service.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
root = Path("/brc")
runtime = Path("/run/brc-managed-test")
data = Path("/fixture/brc-managed-data")
runtime.mkdir(mode=0o711)
data.mkdir(mode=0o755)
cfg = {
    "version": 1, "release": str(root), "agent": "/brc/packages/agent",
    "node": "/usr/bin/node", "control_uid": 10002, "control_gid": 10002,
    "worker_uid": 10001, "worker_gid": 10001, "control_home": str(data / "control"),
    "worker_home": str(data / "worker"), "socket_dir": str(runtime / "socket"),
    "state": str(runtime / "engine"), "scope": "/sys/fs/cgroup/brc-managed-service",
    "pins": "/sys/fs/bpf/brc-managed-service", "audit_root": str(data / "audit"),
}
conf = runtime / "service.json"
conf.write_text(json.dumps(cfg))
os.chmod(conf, 0o644)
cfg = m.read_config(conf)
m.seal(root)
m.verify(cfg)
units = m.units(cfg, conf, Path("/brc-managed-service.py"))
assert "Type=notify" in units[m.BROKER] and "RuntimeDirectoryPreserve=yes" in units[m.BROKER]
assert "BindsTo=" + m.BROKER in units[m.AGENT] and "User=10002" in units[m.AGENT]
m.prepare(cfg)
target = cfg["worker_home"] / "protected"
ordinary = cfg["worker_home"] / "ordinary"
for path, value in ((target, "protected-root-owned-fixture"), (ordinary, "ordinary-root-owned-fixture")):
    path.write_text(value)
    os.chown(path, 10001, 10001)
    os.chmod(path, 0o644)
saved = cfg["control_home"] / "file-permissions.json"
saved.write_text(json.dumps({"version": 3, "enforcement": "native-required", "rules": []}))
os.chown(saved, 10002, 10002)
os.chmod(saved, 0o600)
saved_bytes = saved.read_bytes()
st = target.stat()
dev = (os.major(st.st_dev) << 20) | os.minor(st.st_dev)
plan = f"I {dev} {st.st_ino} 1\n"
audit = cfg["audit_root"] / ("boot-" + m.boot_id())
peer = cfg["socket_dir"] / "control.sock"
manager = runtime / "notify.sock"
def start():
    notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    notify.bind(str(manager))
    notify.settimeout(120)
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "NOTIFY_SOCKET": str(manager)}
    p = subprocess.Popen(["/usr/bin/python3", "/brc-managed-service.py", "--config", str(conf), "broker"], env=env)
    try:
        assert b"READY=1" in notify.recv(1024)
        assert p.poll() is None and peer.is_socket()
        return p
    except Exception:
        p.kill()
        p.wait()
        raise
    finally:
        notify.close()
        manager.unlink()

def stop(p):
    p.terminate()
    assert p.wait(timeout=60) == 0
    assert not peer.exists()
    m.ensure_drained(cfg)

def checked_child(generation, apply=True):
    p = os.fork()
    if p == 0:
        try:
            os.setgroups([])
            os.setgid(10002)
            os.setuid(10002)
            client(generation, apply)
        except BaseException:
            import traceback
            traceback.print_exc()
            os._exit(2)
        os._exit(0)
    _, status = os.waitpid(p, 0)
    assert os.waitstatus_to_exitcode(status) == 0

def command(op, body=b""):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(60)
        s.connect(str(peer))
        s.sendall(op.encode() + b"\n" + body)
        s.shutdown(socket.SHUT_WR)
        out = bytearray()
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            out.extend(chunk)
        assert out == b"RESULT 0\n", (op, out)

def client(generation, apply=True):
    data = plan.encode()
    if apply:
        command(f"apply {generation} {len(data)}", data)
    command(f"status {generation}")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(30)
        s.connect(str(peer))
        stream = s.makefile("rwb", buffering=0)
        stream.write(f"run {generation}\n".encode())
        def receive():
            while True:
                line = stream.readline()
                assert line, "worker exited"
                if line.startswith(b"BRC_RPC "):
                    return json.loads(line[8:])
        assert receive()["ready"]
        for i, (name, deny) in enumerate((("ordinary", False), ("protected", True)), 1):
            request = {"id": i, "name": "read_files", "args": {
                "path": str(cfg["worker_home"]), "files": [{"path": name}]}}
            stream.write(json.dumps(request).encode() + b"\n")
            result = receive()["result"]
            assert bool(result.get("isError")) == deny, result
        stream.close()
    command("drain")

# The ordinary user cannot rerun root fixture setup. Re-exec the same file
# with only the explicit client parameters and no privileged operation.

p = start()
try:
    checked_child(9101)
finally:
    stop(p)
assert target.read_text() == "protected-root-owned-fixture"
assert saved.read_bytes() == saved_bytes
assert (audit / "access.log").stat().st_size >= 48
original_audit = (audit / "access.log").read_bytes()
p = start()
try:
    checked_child(9101, False)
finally:
    stop(p)
assert (audit / "access.log").read_bytes().startswith(original_audit)
print("BRC_MANAGED_SERVICE_READY_RESTART_AUDIT_PASS", flush=True)
controller = [str(root / "bin/brc-controller")]
suffix = list(map(str, (cfg["pins"], cfg["state"], cfg["scope"])))
env = {"PATH": "/usr/bin:/bin", "BRC_NATIVE_AUDIT_DIR": str(audit)}
def local(op, *extra):
    subprocess.run(controller + [op] + suffix + list(extra), env=env, check=True, timeout=60)
# Exercise persistent bounded control journal rotation, independent of
# runtime state. All test contents are synthetic.
(audit / "audit.old").write_bytes(b"earlier-audit")
os.chmod(audit / "audit.old", 0o600)
with (audit / "audit.log").open("r+b") as f:
    f.truncate(1024 * 1024)
local("recover")
assert (audit / "audit.01").read_bytes() == b"earlier-audit"
print("BRC_MANAGED_AUDIT_ARCHIVE_PASS", flush=True)
# Model the loss of runtime kernel objects at reboot: explicit verified
# retirement, then recreate the boot layout, without touching saved policy
# or durable audit. This is not a second physical boot.
local("remove", "9101")
local("retire")
for name in ("lock", "run.lock", "broker.lock"):
    (cfg["state"] / name).unlink(missing_ok=True)
cfg["state"].rmdir()
cfg["scope"].rmdir()
cfg["pins"].rmdir()
(runtime / "engine-image").unlink()
p = start()
try:
    checked_child(9102)
    target.unlink()
    target.write_text("owner-replacement")
    os.chown(target, 10001, 10001)
    os.chmod(target, 0o644)
    # Actual owner final unlink suspends the old identity generation.
    rejected = subprocess.run(controller + ["status"] + suffix + ["9102"], env=env,
                              capture_output=True, timeout=30)
    assert rejected.returncode == 2
    new_st = target.stat()
    plan = f"I {dev} {new_st.st_ino} 1\n"
    checked_child(9103)
    assert target.read_text() == "owner-replacement"
    print("BRC_OWNER_IDENTITY_RETIREMENT_PASS", flush=True)
finally:
    stop(p)
assert saved.read_bytes() == saved_bytes and (audit / "audit.01").exists()
local("remove", "9103")
local("retire")
print("BRC_MANAGED_FRESH_ENGINE_PERSISTENCE_PASS", flush=True)
# Known fixture only. All workers have stopped and maps have been retired.
cfg["scope"].rmdir()
cfg["pins"].rmdir()
shutil.rmtree(runtime)
shutil.rmtree(data)
