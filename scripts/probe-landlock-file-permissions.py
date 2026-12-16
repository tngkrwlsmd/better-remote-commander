#!/usr/bin/env python3
"""Isolated feasibility tests; not a production BRC enforcement backend.

Uses synthetic files only and applies Landlock to forked children, never
to the agent or the parent. Exposes the exact semantic gaps that a future
backend must solve. No external packages, privileges or host policy changes.
"""
import ctypes
import errno
import json
import os
import platform
import tempfile
from pathlib import Path

if platform.system() != "Linux" or platform.machine() not in ("x86_64", "aarch64"):
    raise SystemExit("Unsupported probe platform")

libc = ctypes.CDLL(None, use_errno=True)
CREATE, ADD, RESTRICT = 444, 445, 446
READ_FILE, WRITE_FILE, READ_DIR = 1 << 2, 1 << 1, 1 << 3
REMOVE_DIR, REMOVE_FILE, MAKE_DIR, MAKE_REG = 1 << 4, 1 << 5, 1 << 7, 1 << 8
TRUNCATE = 1 << 14
READ = READ_FILE | READ_DIR
WRITE = WRITE_FILE | TRUNCATE
MAKE = MAKE_DIR | MAKE_REG
REMOVE = REMOVE_DIR | REMOVE_FILE
ALL = READ | WRITE | MAKE | REMOVE

class PathRule(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]

def syscall(number, *args):
    ret = libc.syscall(number, *args)
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return ret

def restrict(rules):
    mask = ctypes.c_uint64(ALL)
    fd = syscall(CREATE, ctypes.byref(mask), ctypes.sizeof(mask), 0)
    try:
        for target, rights in rules:
            p = os.open(str(target), os.O_PATH | os.O_CLOEXEC)
            try:
                attr = PathRule(rights, p)
                syscall(ADD, fd, 1, ctypes.byref(attr), 0)
            finally:
                os.close(p)
        if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
            raise OSError(ctypes.get_errno(), "prctl")
        syscall(RESTRICT, fd, 0)
    finally:
        os.close(fd)

def check(fn):
    try:
        fn()
        return "allowed"
    except OSError as e:
        if e.errno in (errno.EACCES, errno.EPERM):
            return "denied"
        return "error:" + str(e.errno)

def child(rules, operations):
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            restrict(rules)
            result = {name: check(fn) for name, fn in operations}
            os.write(w, json.dumps(result).encode())
        except BaseException as e:
            os.write(w, json.dumps({"error": str(e)}).encode())
        finally:
            os.close(w)
            os._exit(0)
    os.close(w)
    with os.fdopen(r, "rb") as stream:
        result = json.load(stream)
    _, code = os.waitpid(pid, 0)
    if code or "error" in result:
        raise RuntimeError(result)
    return result

def main():
    abi = syscall(CREATE, 0, 0, 1)
    if abi < 3:
        raise RuntimeError("Landlock ABI >=3 required")
    with tempfile.TemporaryDirectory(prefix="brc-landlock-probe-") as tmp:
        root = Path(tmp)
        public, private, backup = (root / name for name in ("public", "private", "backup"))
        for folder in (public, private, backup):
            folder.mkdir()
            (folder / "old.txt").write_text("fixture")
        a = child([(public, ALL), (backup, READ | MAKE | WRITE)], [
            ("public_read", lambda: (public / "old.txt").read_text()),
            ("public_write", lambda: (public / "old.txt").write_text("modified")),
            ("public_create", lambda: (public / "new.txt").write_text("new")),
            ("public_delete", lambda: (public / "new.txt").unlink()),
            ("private_read", lambda: (private / "old.txt").read_text()),
            ("private_write", lambda: (private / "old.txt").write_text("modified")),
            ("private_create", lambda: (private / "new.txt").write_text("new")),
            ("private_delete", lambda: (private / "old.txt").unlink()),
            ("backup_create", lambda: (backup / "new.txt").write_text("new")),
            ("backup_delete", lambda: (backup / "old.txt").unlink()),
            # Metadata is not covered by this ABI's filesystem rights.
            ("private_metadata_write", lambda: os.chmod(str(private / "old.txt"), 0o600)),
            # Parent listing cannot be allowed without extending read_dir
            # to the private subtree in the same allowlist layer.
            ("parent_list", lambda: list(root.iterdir())),
        ])
        assert all(a["public_" + k] == "allowed" for k in ("read", "write", "create", "delete")), a
        assert all(a["private_" + k] == "denied" for k in ("read", "write", "create", "delete")), a
        assert a["backup_create"] == "allowed" and a["backup_delete"] == "denied", a
        # Demonstrate the parent-directory remove right applies to ALL files,
        # not just the individual file whose read/write permission is denied.
        remove_dir = root / "individual"
        remove_dir.mkdir()
        protected, ordinary = remove_dir / "protected.txt", remove_dir / "ordinary.txt"
        protected.write_text("protected")
        ordinary.write_text("ordinary")
        b = child([(remove_dir, REMOVE), (ordinary, READ_FILE | WRITE)], [
            ("protected_read", lambda: protected.read_text()),
            ("ordinary_delete", lambda: ordinary.unlink()),
            ("protected_delete", lambda: protected.unlink()),
        ])
        assert b == {"protected_read": "denied", "ordinary_delete": "allowed", "protected_delete": "allowed"}, b
        # The local owner and agent remain outside the test child's domain.
        assert (private / "old.txt").read_text() == "fixture"
        print(json.dumps({"abi": abi, "folder_access": a, "individual_delete_limitation": b,
                          "parent_unrestricted": True}, indent=2, sort_keys=True))

if __name__ == "__main__":
    main()
