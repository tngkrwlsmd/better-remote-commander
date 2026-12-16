#!/usr/bin/python3
"""Record verified agent deployments and compact immutable recorded releases."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode=True

ROOT=Path("/opt/brc-managed-agent")
HISTORY=Path("/var/lib/brc-platform-deploy/managed-agent-releases/history.json")
ROLLBACK=Path("/home/backups/brc-agent-rollback-current")
UNIT=Path("/etc/systemd/system/brc-managed-agent.service")
MARKER=Path("/var/lib/brc-storage-guard/agent-compaction-last.json")
def trusted(path,name):
    p=Path(path)
    s=p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:
        raise RuntimeError("unsafe maintenance module")
    spec=importlib.util.spec_from_file_location(name,p)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
g=trusted("/usr/local/libexec/brc-storage-guard.py","guard")
im=trusted("/usr/local/libexec/brc-image-retention.py","retention")
c=trusted("/usr/local/libexec/brc-release-compaction.py","compaction")
REFS=[x for x in [
    "/etc/systemd/system","/usr/lib/systemd/system","/run/systemd/system","/run/systemd/transient",
    "/etc/cron.d","/etc/crontab","/var/spool/cron","/usr/local/libexec","/usr/local/bin","/usr/local/sbin",
    "/etc/brc-managed-agent-web-mode.json","/var/backups", "/home/backups/brc-agent-rollback-current", "/home/backups/brc-arc-current",
    "/home/ubuntu/.config/systemd","/home/ubuntu/.bashrc","/home/ubuntu/.profile"
] if Path(x).exists()]
def active():
    pid=subprocess.check_output(["systemctl","show","brc-managed-agent","-p","MainPID","--value"],text=True,timeout=10).strip()
    exe=os.readlink("/proc/"+pid+"/exe")
    match=re.fullmatch(str(ROOT)+r"/([a-f0-9]{12})/runtime/node",exe)
    if not match:raise RuntimeError("unrecognized live agent executable")
    path=g.validate_release(ROOT,match[1])
    if not g.live_release(path):raise RuntimeError("live agent identity mismatch")
    return path
def records():
    data=g.private_json(HISTORY,{})
    rows=data.get("records",[])
    if data.get("schema")!=1 or data.get("root")!=str(ROOT) or len(rows)<2:
        raise RuntimeError("verified release history unavailable")
    for r in rows:
        if set(r)!={"revision","digest"} or not re.fullmatch(r"[a-f0-9]{12}",r["revision"]) or not re.fullmatch(r"[a-f0-9]{64}",r["digest"]):
            raise RuntimeError("invalid release record")
    if len({r["revision"] for r in rows})!=len(rows):raise RuntimeError("duplicate release record")
    return rows
def replace(path,data):
    if path.is_symlink():raise RuntimeError("unsafe rollback file")
    fd,name=tempfile.mkstemp(prefix=".agent-retention-",dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(name,path)
    finally:
        if os.path.exists(name):os.unlink(name)
def rollback_config(cur,prev,expected):
    im.private_dir(ROLLBACK)
    raw=UNIT.read_bytes()
    if os.fsencode(str(cur)+"/runtime/node") not in raw or os.fsencode(str(cur)+"/dist/cli.js") not in raw:
        raise RuntimeError("service paths disagree with live agent")
    proposed=raw.replace(os.fsencode(str(cur)),os.fsencode(str(prev)))
    config=ROLLBACK/"brc-managed-agent.service"
    meta=ROLLBACK/"rollback.json"
    value={"current":cur.name,"rollback":prev.name,"digest":expected}
    if g.private_json(meta,{})==value and im.private_bytes(config)==proposed:return
    if g.release_digest(prev)!=expected:raise RuntimeError("rollback release digest mismatch")
    with tempfile.TemporaryDirectory(dir=ROLLBACK) as tmp:
        candidate=Path(tmp)/config.name;candidate.write_bytes(proposed)
        subprocess.run(["systemd-analyze","verify",str(candidate)],check=True,capture_output=True,timeout=45)
    replace(config,proposed)
    g.atomic_json(meta,value)
def register(revision,expected_digest):
    if not re.fullmatch(r"[a-f0-9]{64}",expected_digest):
        raise RuntimeError("verified installation digest required")
    cur=active()
    if cur.name!=revision:raise RuntimeError("candidate is not running")
    rows=records()
    previous=rows[-2] if rows[-1]["revision"]==revision else rows[-1]
    prev=g.validate_release(ROOT,previous["revision"])
    # Verify entire trees and content before changing recovery references.
    list(c.tree(cur,0));list(c.tree(prev,0))
    if g.release_digest(cur)!=expected_digest:raise RuntimeError("candidate changed since validation")
    if g.release_digest(prev)!=previous["digest"]:raise RuntimeError("previous verified release changed")
    for p in (cur,prev):
        checked=subprocess.run(["runuser","-u","ubuntu","--",str(p/"runtime/node"),str(p/"dist/cli.js"),"--version"],capture_output=True,text=True,check=True,timeout=30)
        if not checked.stdout.startswith("brc-agent "):raise RuntimeError("version smoke test failed")
    if active()!=cur:raise RuntimeError("agent changed during validation")
    config=ROLLBACK/"brc-managed-agent.service";meta=ROLLBACK/"rollback.json"
    original_config=im.private_bytes(config);original_meta=g.private_json(meta,{})
    rollback_config(cur,prev,previous["digest"])
    try:
        removed=g.record_release(ROOT,revision,HISTORY,REFS,expected_digest=expected_digest)
    except Exception:
        # If history was not advanced, restore its matching rollback metadata.
        if records()[-1]["revision"]!=revision:
            replace(config,original_config);g.atomic_json(meta,original_meta)
        raise
    return {"current":revision,"rollback":prev.name,"retired":removed}
def maintain():
    rows=records();current,previous=rows[-1],rows[-2]
    cur=active()
    if cur.name!=current["revision"]:
        raise RuntimeError("live release not registered: validate artifact/installation and run record first")
    prev=g.validate_release(ROOT,previous["revision"])
    rollback_config(cur,prev,previous["digest"])
    removed=[]
    if len(rows)>2:
        removed=g.record_release(ROOT,cur.name,HISTORY,REFS,expected_digest=current["digest"])
    pair={"current":current,"rollback":previous}
    prior=g.private_json(MARKER,{})
    if prior.get("pair")==pair:
        return {"current":cur.name,"rollback":prev.name,"retired":removed,"compaction":"already verified"}
    if g.live_release(prev):raise RuntimeError("rollback is executing")
    if g.release_digest(cur)!=current["digest"] or g.release_digest(prev)!=previous["digest"]:
        raise RuntimeError("release digest mismatch before compaction")
    before=g.fs("/")["available"]
    result=c.compact_releases(cur,prev,True)
    if active()!=cur or g.release_digest(cur)!=current["digest"] or g.release_digest(prev)!=previous["digest"]:
        raise RuntimeError("release digest mismatch after compaction")
    result["net_bytes"]=g.fs("/")["available"]-before
    g.atomic_json(MARKER,{"pair":pair,"result":result})
    return {"current":cur.name,"rollback":prev.name,"retired":removed,"compaction":result}
def main():
    if os.geteuid()!=0:raise SystemExit("root required")
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project",required=True,type=Path)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--record",metavar="REVISION")
    group.add_argument("--maintain",action="store_true")
    parser.add_argument("--expected-digest")
    args=parser.parse_args()
    if args.project.resolve()!=args.project:raise RuntimeError("unsafe project path")
    # LOCKS is initialized when the existing module is imported; set only its
    # project lock path, retaining the three administrator-owned locks.
    im.LOCKS=(args.project/".git/brc-platform-build.lock",*im.LOCKS[1:])
    with im.locks():
        result=register(args.record,args.expected_digest or "") if args.record else maintain()
    print(json.dumps(result,sort_keys=True))
    if args.record:
        subprocess.run(["systemctl","start","--no-block","brc-storage-maintenance.service"],check=True,timeout=20)
if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
