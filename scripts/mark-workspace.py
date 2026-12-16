#!/usr/bin/env python3
"""Mark an explicitly disposable, private build workspace."""
import json, os, stat, sys, time
from pathlib import Path

def mark(path, purpose, pid):
    path=Path(path)
    s=path.lstat()
    if path.resolve()!=path or not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode&0o077:
        raise ValueError("workspace must be a private real directory")
    start=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()[19]
    record={"schema":1,"purpose":purpose,"pid":pid,"start_ticks":start,
            "boot_id":Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "created":int(time.time())}
    fd=os.open(path/".brc-workspace.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as f:json.dump(record,f)
if __name__=="__main__":
    mark(sys.argv[1],sys.argv[2],int(sys.argv[3]))
