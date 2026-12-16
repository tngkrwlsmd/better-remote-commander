#!/usr/bin/python3
"""Compact identical immutable files without removing package functionality."""
import argparse
import collections
import hashlib
import os
from pathlib import Path
import stat
import tempfile

MIN_SIZE = 16384

def tree(root, owner):
    root = Path(root)
    if not root.is_absolute() or root.resolve() != root:
        raise ValueError("package root must be a real absolute path")
    if not root.is_dir():
        raise ValueError("package root is not a directory")
    dev = root.stat().st_dev
    def fail(exc):
        raise exc
    for base, dirs, files in os.walk(root, followlinks=False, onerror=fail):
        base = Path(base)
        for name in [".", *dirs, *files]:
            p = base / name
            s = p.lstat()
            if s.st_dev != dev:
                raise ValueError("package crosses filesystem")
            if stat.S_ISLNK(s.st_mode):
                continue
            if s.st_uid != owner or s.st_mode & 0o022:
                raise ValueError("non-private package entry: " + str(p.relative_to(root)))
            if stat.S_ISREG(s.st_mode):
                if s.st_size >= MIN_SIZE and not s.st_mode & 0o6000:
                    yield p, s
            elif not stat.S_ISDIR(s.st_mode):
                raise ValueError("special package entry")

def signature(s):
    return s.st_dev, s.st_ino, s.st_size, s.st_mode, s.st_uid, s.st_gid, s.st_mtime_ns, s.st_ctime_ns

def group(s):
    return s.st_size, stat.S_IMODE(s.st_mode), s.st_uid, s.st_gid

def digest(p, expected):
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode) or signature(before) != signature(expected):
            raise ValueError("file changed during compaction")
        value = hashlib.file_digest(f, "sha256").digest()
        if signature(os.fstat(f.fileno())) != signature(before):
            raise ValueError("file changed during hashing")
    return value

def metadata_safe(p):
    # Don't merge files with extended metadata, ACLs or capabilities.
    return not os.listxattr(p, follow_symlinks=False)

def link_identical(src, dst, source, target, expected_hash):
    # A hard link preserves both names, mode, owner and content; never modify
    # the shared inode. Only replace the target's directory entry atomically.
    if target.st_nlink != 1 or source.st_dev != target.st_dev:
        return 0
    if group(source) != group(target) or not metadata_safe(src) or not metadata_safe(dst):
        return 0
    if signature(src.lstat()) != signature(source) or signature(dst.lstat()) != signature(target):
        raise ValueError("file changed before linking")
    if digest(src, source) != expected_hash or digest(dst, target) != expected_hash:
        raise ValueError("file content changed before linking")
    with tempfile.TemporaryDirectory(prefix=".brc-compact-", dir=dst.parent) as tmp:
        link = Path(tmp) / "file"
        os.link(src, link, follow_symlinks=False)
        # Linking changes ctime and link count on src, not the content.
        linked = link.lstat()
        if (linked.st_dev, linked.st_ino) != (source.st_dev, source.st_ino):
            raise ValueError("unexpected hard link")
        if signature(dst.lstat()) != signature(target):
            raise ValueError("target changed before replacement")
        os.replace(link, dst)
    if not os.path.samefile(src, dst):
        raise ValueError("hard link verification failed")
    return target.st_blocks * 512

def compact_package(root, apply=False):
    root = Path(root)
    groups = collections.defaultdict(list)
    for path, s in tree(root, os.geteuid()):
        if metadata_safe(path):
            groups[group(s)].append((path, s))
    count = saved = 0
    for entries in groups.values():
        if len(entries) < 2:
            continue
        known = {}
        for path, s in sorted(entries):
            s = path.lstat()
            value = digest(path, s)
            src = known.setdefault(value, path)
            if src == path or os.path.samefile(src, path) or s.st_nlink != 1:
                continue
            amount = link_identical(src, path, src.lstat(), s, value) if apply else s.st_blocks * 512
            if amount:
                saved += amount
                count += 1
    return {"files": count, "bytes": saved, "apply": apply}

def compact_releases(current, previous, apply=False):
    current, previous = Path(current), Path(previous)
    if current.parent != previous.parent or current == previous:
        raise ValueError("distinct sibling releases required")
    # Validate both entire trees first. Only known immutable dependency/runtime
    # paths with the same relative name may share bytes across releases.
    files = {p.relative_to(current): (p, s) for p, s in tree(current, os.geteuid())}
    candidates = list(tree(previous, os.geteuid()))
    count = saved = 0
    for target, t in candidates:
        rel = target.relative_to(previous)
        if rel.parts[0] not in ("node_modules", "runtime"):
            continue
        entry = files.get(rel)
        if entry is None:
            continue
        src, _ = entry
        s, t = src.lstat(), target.lstat()
        if t.st_nlink != 1 or os.path.samefile(src, target) or group(s) != group(t):
            continue
        if not metadata_safe(src) or not metadata_safe(target):
            continue
        value = digest(src, s)
        if digest(target, t) != value:
            continue
        amount = link_identical(src, target, s, t, value) if apply else t.st_blocks * 512
        if amount:
            count += 1
            saved += amount
    return {"files": count, "bytes": saved, "apply": apply}

if __name__ == "__main__":
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    print(json.dumps(compact_package(args.package.absolute(), args.apply)))
