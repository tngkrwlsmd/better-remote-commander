#!/usr/bin/python3
"""Keep the healthy BRC/ARC deployment and its verified immediate rollback."""
import argparse
import contextlib
import datetime
import time
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import shutil
import stat
import subprocess
import sys

BACKUPS = Path("/home/backups/brc-platform-deploy")
HISTORY = Path("/home/backups/brc-retired-recovery/platform")
LOCKS = (
    Path(os.environ.get("BRC_PROJECT_ROOT", str(Path(__file__).resolve().parent.parent))) / ".git/brc-platform-build.lock",
    Path("/var/lib/brc-health-watchdog/lock"),
    Path("/var/lib/brc-platform-deploy/managed-agent-install.lock"),
    Path("/run/lock/brc-managed-agent-update.lock"),
)
SERVICES = {
    "brc": ("better-remote-commander-relay-1", "brc-relay-local"),
    "arc": ("arc-relay", "arc-relay-local"),
}
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
TAG = re.compile(r"(brc-relay-local|arc-relay-local):[A-Za-z0-9_.-]+\Z")


class Refused(RuntimeError):
    pass


def run(*args, timeout=45):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise Refused(f"{args[0]} {args[1]} timed out; do not repeat before checking state") from exc
    if result.returncode:
        raise Refused(f"{args[0]} {args[1]} failed ({result.returncode})")
    return result.stdout


@contextlib.contextmanager
def locks():
    with contextlib.ExitStack() as stack:
        for p in LOCKS:
            fd = os.open(p, os.O_NOFOLLOW | os.O_RDWR | os.O_CLOEXEC)
            stack.callback(os.close, fd)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise Refused("unsafe lock")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Refused("concurrent build, deployment or maintenance") from exc
        yield


def private_dir(p):
    s = p.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o077:
        raise Refused(f"not a private root directory: {p.name}")


def private_bytes(p, limit=32_000_000):
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_nlink != 1 or s.st_size > limit:
            raise Refused(f"unsafe backup file: {p.name}")
        return f.read()


def validated_record(directory, service):
    private_dir(directory)
    record = json.loads(private_bytes(directory / "retention.json"))
    if set(record) != {"schema", "service", "old", "new", "dbSha256", "composeSha256", "verifiedAt"}:
        raise Refused("unknown retention record")
    if record["schema"] != 1 or record["service"] != service or type(record["verifiedAt"]) is not int:
        raise Refused("invalid retention identity")
    if any(not IMAGE_ID.fullmatch(record[k]) for k in ("old", "new")):
        raise Refused("invalid image ID")
    if record["old"] == record["new"]:
        raise Refused("no distinct rollback image")
    images = json.loads(private_bytes(directory / "images.json"))
    if any(images.get(k) != record[k] for k in ("old", "new")):
        raise Refused("backup image mismatch")
    data = private_bytes(directory / "relay.sqlite")
    if hashlib.sha256(data).hexdigest() != record["dbSha256"]:
        raise Refused("backup DB digest mismatch")
    if private_bytes(directory / "relay.sqlite.sha256").decode().strip() != record["dbSha256"]:
        raise Refused("backup DB checksum mismatch")
    if hashlib.sha256(private_bytes(directory / "compose.original")).hexdigest() != record["composeSha256"]:
        raise Refused("backup Compose digest mismatch")
    wal = directory / "relay.sqlite-wal"
    if wal.exists() and wal.stat().st_size:
        raise Refused("backup WAL is not empty")
    db = directory / "relay.sqlite"
    with contextlib.closing(sqlite3.connect(db.as_uri() + "?mode=ro&immutable=1", uri=True)) as con:
        if con.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise Refused("backup database integrity failure")
    return record


def live():
    ids = run("docker", "ps", "-aq").split()
    if not ids:
        raise Refused("no containers found")
    containers = json.loads(run("docker", "inspect", *ids))
    used = {c["Image"] for c in containers}
    running = {}
    for key, (name, _) in SERVICES.items():
        matches = [c for c in containers if c["Name"].lstrip("/") == name]
        if len(matches) != 1:
            raise Refused(f"{key} container missing or ambiguous")
        c = matches[0]
        if not c["State"]["Running"] or c["State"].get("Health", {}).get("Status") != "healthy":
            raise Refused(f"{key} is not healthy")
        running[key] = (c["Id"], c["Image"])
    return used, running


def tags():
    # ctr only reads names: unlike Docker image ls, this does not calculate
    # the sizes of hundreds of intermediate image layers.
    names = []
    for ref in run("ctr", "-n", "moby", "images", "list", "-q").splitlines():
        name = ref.removeprefix("docker.io/library/")
        if TAG.fullmatch(name):
            names.append(name)
    names = sorted(set(names))
    if not names:
        raise Refused("no managed image tags")
    infos = json.loads(run("docker", "image", "inspect", *names, timeout=120))
    result = {}
    created = {}
    for info in infos:
        # Docker timestamps are ISO-8601; parse without trusting tag names.
        stamp = datetime.datetime.fromisoformat(info["Created"].replace("Z", "+00:00"))
        created[info["Id"]] = stamp.timestamp()
        for tag in info.get("RepoTags") or []:
            tag = tag.removeprefix("docker.io/library/")
            if TAG.fullmatch(tag):
                result[tag] = info["Id"]
    if set(result) != set(names):
        raise Refused("containerd and Docker image references disagree")
    return result, created


def pending(mapping, created, records, now):
    """A single newest candidate per relay may be between build and deployment.

    This temporary protection expires after six hours, and never permanently
    pins old images. Builds using the deployment lock remain protected too.
    """
    protected = set()
    for service, (_, repo) in SERVICES.items():
        record = records[service][1]
        ids = {v for k, v in mapping.items() if k.startswith(repo + ":")}
        recent = [v for v in ids if v not in (record["old"], record["new"])
                  and record["verifiedAt"] / 1e9 < created[v] <= now
                  and now - created[v] < 6 * 3600]
        if recent:
            protected.add(max(recent, key=lambda v: (created[v], v)))
    return protected


def selected_records(running):
    st = BACKUPS.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        raise Refused("unsafe deployment backup directory")
    records = {}
    for service in SERVICES:
        available = []
        for p in BACKUPS.glob(service + "-*"):
            if not re.fullmatch(service + r"-[a-z0-9_]{8}", p.name):
                continue
            marker = p / "retention.json"
            if marker.exists():
                record = validated_record(p, service)
                available.append((record["verifiedAt"], p, record))
        if not available:
            raise Refused(f"{service} has no verified deployment backup")
        _, p, record = max(available, key=lambda item: item[0])
        if record["new"] != running[service][1]:
            raise Refused(f"{service} current image differs from latest verified record")
        records[service] = (p, record)
    return records


def choose(mapping, used, running, records):
    keep = set(used)
    for service, (_, repo) in SERVICES.items():
        record = records[service][1]
        if record["new"] != running[service][1]:
            raise Refused("running image changed")
        for ident in (record["new"], record["old"]):
            if not any(tag.startswith(repo + ":") and value == ident for tag, value in mapping.items()):
                raise Refused(f"{service} current/rollback image lacks a managed tag")
            keep.add(ident)
    return sorted(tag for tag, ident in mapping.items() if ident not in keep)


def archive_superseded(records):
    # Historical databases/configs remain available as records, not active
    # rollback instructions. No database or authentication data is deleted.
    root = HISTORY.parent
    for p in (root, HISTORY):
        p.mkdir(mode=0o700, exist_ok=True)
        private_dir(p)
    for service, (latest, _) in records.items():
        for p in BACKUPS.glob(service + "-*"):
            if p == latest or not re.fullmatch(service + r"-[a-z0-9_]{8}", p.name):
                continue
            private_dir(p)
            # Superseded verified snapshots are replaceable recovery data.
            # Unknown or failed snapshots remain in restricted history.
            allowed = {"compose.original", "images.json", "relay.sqlite", "relay.sqlite.sha256",
                       "relay.sqlite-shm", "relay.sqlite-wal", "before.log", "stopped.log",
                       "after.log", "retention.json"}
            entries = list(p.iterdir())
            if (p / "retention.json").is_file():
                previous = validated_record(p, service)
                if previous["verifiedAt"] < records[service][1]["verifiedAt"] and all(
                    e.name in allowed and stat.S_ISREG(e.lstat().st_mode)
                    and e.lstat().st_uid == 0 and e.lstat().st_nlink == 1 for e in entries
                ):
                    if not shutil.rmtree.avoids_symlink_attacks:
                        raise Refused("safe recursive removal unavailable")
                    shutil.rmtree(p)
                    print("removed superseded verified backup:", p.name, flush=True)
                    continue
            dest = HISTORY / p.name
            if dest.exists() or dest.is_symlink():
                raise Refused("historical backup collision")
            p.rename(dest)
            print("archived historical backup:", p.name, flush=True)


def maintain(apply=False):
    used, running = live()
    records = selected_records(running)
    mapping, created = tags()
    staged = pending(mapping, created, records, time.time())
    plan = choose(mapping, used | staged, running, records)
    output = {
        "keep": {s: {"current": records[s][1]["new"], "rollback": records[s][1]["old"],
                     "backup": records[s][0].name} for s in SERVICES},
        "remove_tags": plan,
        "pending": sorted(staged),
        "apply": apply,
    }
    print(json.dumps(output, sort_keys=True), flush=True)
    if not apply:
        return output
    for tag in plan:
        now_used, now_running = live()
        if now_running != running or now_used != used:
            raise Refused("container set changed during cleanup")
        if mapping[tag] in now_used:
            raise Refused("image became used")
        ident = run("docker", "image", "inspect", "--format", "{{.Id}}", tag).strip()
        if ident != mapping[tag]:
            raise Refused("image tag changed")
        run("docker", "image", "rm", "--no-prune", tag, timeout=90)
        print("removed tag:", tag, flush=True)
    # Both rollback images have named tags, and Docker protects container
    # references; only untagged images are eligible. Never prune volumes.
    if live() != (used, running):
        raise Refused("container set changed before dangling prune")
    after_tags, _ = tags()
    if choose(after_tags, used | staged, running, records):
        raise Refused("old managed tags remain")
    out = run("docker", "image", "prune", "--force", timeout=240)
    print("dangling prune:", next((s for s in out.splitlines() if s.startswith("Total reclaimed space:")), "completed"), flush=True)
    if live() != (used, running):
        raise Refused("container set changed after cleanup")
    final_tags, _ = tags()
    if choose(final_tags, used | staged, running, records):
        raise Refused("managed image retention verification failed")
    archive_superseded(records)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise Refused("root required")
    with locks():
        maintain(args.apply)


if __name__ == "__main__":
    try:
        main()
    except (Refused, OSError, ValueError, KeyError, sqlite3.Error) as exc:
        print("Retention refused:", exc, file=sys.stderr)
        raise SystemExit(1)
