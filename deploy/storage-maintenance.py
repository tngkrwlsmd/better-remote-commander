#!/usr/bin/python3 -I
"""Run verified relay/agent retention and refresh the private backup catalogue."""
import argparse
import contextlib
import importlib.util
import io
import json
import os
import stat
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True

def trusted_module(path, name):
    p = Path(path)
    st = p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        raise RuntimeError("unsafe maintenance module")
    spec = importlib.util.spec_from_file_location(name, p)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root",type=Path,required=True)
    project=parser.parse_args().project_root
    if not project.is_absolute() or not (project/".git").is_dir():
        raise ValueError("absolute repository path required")
    os.environ["BRC_PROJECT_ROOT"]=str(project.resolve())
    g=trusted_module("/usr/local/libexec/brc-storage-guard.py","guard")
    im=trusted_module("/usr/local/libexec/brc-image-retention.py","image_retention")
    agent=trusted_module("/usr/local/libexec/brc-agent-release-retention.py","agent_retention")
    catalog=trusted_module("/usr/local/libexec/brc-backup-catalog.py","backup_catalog")
    report={}
    before=g.fs("/")["available"]
    def attempt(name,fn):
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                result=fn()
            report[name]={"ok":True,"result":result}
        except Exception as exc:
            report[name]={"ok":False,"error":str(exc)[:500]}
    def cache():
        policy=g.retention_policy()
        if not policy or not policy["cache"]:
            return "disabled by retention policy"
        result=im.run("docker","builder","prune","--force","--filter","until=24h","--keep-storage","256MB",timeout=150)
        return next((s for s in result.splitlines() if s.startswith("Total")),"completed")
    try:
        with im.locks():
            attempt("releases",agent.maintain)
            attempt("images",lambda:im.maintain(True))
            attempt("cache",cache)
            attempt("backup_catalog",lambda:catalog.generate(Path("/home/backups")))
    except Exception as exc:
        report["lock"]={"ok":False,"error":str(exc)[:500]}
    after=g.fs("/")
    report.update(before_bytes=before,after_bytes=after["available"],
                  net_bytes=after["available"]-before,time=int(time.time()))
    g.atomic_json(Path("/var/lib/brc-storage-guard/maintenance-last.json"),report)
    ok=all(v.get("ok",True) for v in report.values() if isinstance(v,dict))
    if not ok:
        g.atomic_json(Path("/var/lib/brc-storage-guard/maintenance-last-failure.json"),report)
    print(json.dumps({"healthy":ok and after["percent"]<80 and after["available"]>=10_000_000_000,
                      "disk_available_bytes":after["available"],"disk_used_percent":after["percent"],
                      "failed_steps":sorted(k for k,v in report.items() if isinstance(v,dict) and not v.get("ok",True))}))
    return 0 if ok else 1

if __name__=="__main__":
    sys.exit(main())
