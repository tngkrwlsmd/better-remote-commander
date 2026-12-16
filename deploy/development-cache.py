#!/usr/bin/python3
"""Clean idle, regenerable development caches as their unprivileged owner."""
import argparse, contextlib, fcntl, json, os, pwd, shutil, stat, subprocess, time
from pathlib import Path
MIB=1024*1024
DAY=86400
POLICY=(
    (".cache/uv",256,"uv"),
    ("@state/plugins/uv/cache",128,"managed-uv"),
    (".cache/pnpm",128,"directory"),
    (".cache/node",64,"directory"),
    (".nvm/.cache",64,"directory"),
    (".npm/_cacache",128,"directory"),
)
def inventory(path,uid):
    if path.resolve()!=path or not path.is_dir() or path.is_symlink():
        raise ValueError("unsafe cache root")
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        m=Path(line.split()[4].replace("\\040"," "))
        if m==path or m.is_relative_to(path):raise ValueError("mounted cache path")
    dev=path.stat().st_dev
    size=0; latest=0; seen=set(); stack=[path]
    while stack:
        p=stack.pop(); s=p.lstat()
        if s.st_dev!=dev or s.st_uid!=uid:
            raise ValueError("foreign cache file or mount")
        latest=max(latest,s.st_mtime)
        key=(s.st_dev,s.st_ino)
        if key not in seen:
            size+=s.st_blocks*512;seen.add(key)
        if stat.S_ISDIR(s.st_mode):stack.extend(p.iterdir())
        elif not (stat.S_ISREG(s.st_mode) or stat.S_ISLNK(s.st_mode)):
            raise ValueError("special cache entry")
    return size,latest
def eligible(size,modified,limit,now):
    age=now-modified
    return (size>=limit*MIB and age>=DAY) or (size>=8*MIB and age>=7*DAY)
def busy(home,paths,project,uid):
    parents={os.getpid()}; p=os.getppid()
    while p>1 and p not in parents:
        parents.add(p)
        try:p=int(Path("/proc",str(p),"status").read_text().split("PPid:")[1].split()[0])
        except (OSError,ValueError,IndexError):break
    needles=[os.fsencode(str(x)) for x in paths]
    project=str(project)
    tools={"uv","uvx","npm","pnpm","corepack","npx","tsc","npm-cli.js","npx-cli.js","pnpm.cjs","pnpm.js","corepack.js"}
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit() or int(proc.name) in parents:continue
        try:
            if proc.stat().st_uid not in {uid,0}:continue
            exe=os.readlink(proc/"exe"); cwd=os.readlink(proc/"cwd")
            cmd=(proc/"cmdline").read_bytes()
            env=(proc/"environ").read_bytes(); maps=(proc/"maps").read_bytes()
            if (cwd==project or cwd.startswith(project+"/")) and Path(exe).name not in {"bash","sh","dash","zsh"}:return True
            if Path(exe).name in tools or any(Path(os.fsdecode(a)).name in tools for a in cmd.split(b"\0")[:5]):return True
            if any(n in cmd or n in env or n in maps or n in os.fsencode(cwd) or n in os.fsencode(exe) for n in needles):return True
            for fd in (proc/"fd").iterdir():
                try:
                    name=os.fsencode(os.readlink(fd))
                    if any(n in name for n in needles):return True
                except FileNotFoundError:pass
        except (FileNotFoundError,ProcessLookupError):continue
        except PermissionError:return True
    return False

# Path-count maintenance is deliberately confined to BRC-owned scratch roots
# and pnpm's project registry. No name-only deletion of arbitrary old trees.
def workspace_alive(record):
    if record["boot_id"]!=Path("/proc/sys/kernel/random/boot_id").read_text().strip():
        return False
    try:
        start=Path(f"/proc/{record['pid']}/stat").read_text().rsplit(")",1)[1].split()[19]
        return start==record["start_ticks"]
    except FileNotFoundError:
        return False

def path_counts(root,uid):
    st=root.lstat()
    if not stat.S_ISDIR(st.st_mode) or root.resolve()!=root or st.st_uid!=uid:
        raise ValueError("unsafe workspace root")
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        m=Path(line.split()[4].replace("\\040"," "))
        if m==root or m.is_relative_to(root):raise ValueError("mounted workspace")
    count=0;latest=0;stack=[root]
    while stack:
        p=stack.pop();s=p.lstat()
        if s.st_dev!=st.st_dev or s.st_uid!=uid:raise ValueError("foreign workspace item")
        count+=1;latest=max(latest,s.st_mtime)
        if stat.S_ISDIR(s.st_mode):stack.extend(p.iterdir())
        elif not (stat.S_ISREG(s.st_mode) or stat.S_ISLNK(s.st_mode)):
            raise ValueError("special workspace item")
    return count,latest

def disposable_workspace(root,uid,now,purpose):
    marker=root/".brc-workspace.json"
    try:s=marker.lstat()
    except FileNotFoundError:return False,"unmarked"
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=uid or s.st_mode&0o077 or s.st_size>2048:
        return False,"invalid marker"
    if root.lstat().st_mode&0o077:return False,"nonprivate workspace"
    try:
        fd=os.open(marker,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        with os.fdopen(fd,"rb") as f:
            checked=os.fstat(f.fileno())
            if (checked.st_dev,checked.st_ino)!=(s.st_dev,s.st_ino) or not stat.S_ISREG(checked.st_mode):
                return False,"changed marker"
            record=json.loads(f.read(2049))
        if checked.st_size>2048:return False,"oversize marker"
        if (set(record)!={"schema","purpose","pid","start_ticks","boot_id","created"}
            or record["schema"]!=1 or record["purpose"]!=purpose
            or type(record["pid"]) is not int or record["pid"]<2
            or type(record["created"]) is not int
            or not isinstance(record["start_ticks"],str) or not record["start_ticks"].isdigit()
            or not isinstance(record["boot_id"],str)):
            return False,"invalid marker"
        if workspace_alive(record):return False,"live workspace"
        count,latest=path_counts(root,uid)
        if now-max(latest,record["created"])<DAY:return False,"grace period"
        return True,count
    except (OSError,ValueError,KeyError,TypeError):
        return False,"unverified workspace"

def stale_project_link(p,home,uid,now):
    import re
    if not re.fullmatch("[a-f0-9]{32,64}",p.name):return False
    try:
        s=p.lstat()
        if not stat.S_ISLNK(s.st_mode) or s.st_uid!=uid or now-s.st_mtime<DAY:return False
        target=(p.parent/os.readlink(p)).resolve(strict=False)
        if target==home or not target.is_relative_to(home):return False
        try:target.stat()
        except FileNotFoundError:return True
        return False
    except (OSError,RuntimeError):
        return False

def maintain_paths(home,uid,project,now,apply,execute,tmp=Path("/tmp")):
    roots=[]
    patterns=((tmp,"brc-test-run-","test"),(tmp,"brc-platform-build-","platform-build"),
              (home,".brc-server-build.","server-build"))
    for parent,prefix,purpose in patterns:
        if parent.resolve()!=parent:continue
        for p in parent.iterdir():
            if p.name.startswith(prefix) and p.is_dir() and not p.is_symlink() and p.lstat().st_uid==uid:
                roots.append((p,purpose))
    result={"workspace_roots":len(roots),"workspace_entries":0,"unmarked_roots":0,
            "held_roots":0,"removed_roots":0,"removed_entries":0,
            "stale_project_links":0,"removed_project_links":0,"legacy_stage_markers":0,
            "legacy_ui_roots":0,"legacy_ui_entries":0}
    for p,purpose in roots:
        try:count,_=path_counts(p,uid)
        except (OSError,ValueError):
            result["held_roots"]+=1;continue
        result["workspace_entries"]+=count
        due,reason=disposable_workspace(p,uid,now,purpose)
        if not due:
            if reason=="unmarked":result["unmarked_roots"]+=1
            else:result["held_roots"]+=1
            continue
        if apply and not busy(home,[p],project,uid):
            due2,reason2=disposable_workspace(p,uid,now,purpose)
            if due2 and reason2==count:
                execute(["/usr/bin/rm","-rf","--one-file-system","--",p],90)
                if p.exists() or p.is_symlink():raise ValueError("workspace removal incomplete")
                result["removed_roots"]+=1;result["removed_entries"]+=count
    import re
    store=home/".local/share/pnpm/store"
    if store.is_dir() and store.resolve()==store:
        for v in store.iterdir():
            if not re.fullmatch(r"v[0-9]+",v.name):continue
            registry=v/"projects"
            if not registry.is_dir() or registry.resolve()!=registry or registry.stat().st_uid!=uid:continue
            for p in registry.iterdir():
                if not stale_project_link(p,home,uid,now):continue
                result["stale_project_links"]+=1
                if apply and not busy(home,[p],project,uid) and stale_project_link(p,home,uid,now):
                    execute(["/usr/bin/rm","--",p],15)
                    if p.is_symlink() or p.exists():raise ValueError("project link removal incomplete")
                    result["removed_project_links"]+=1
    # Old unmarked UI output is reported, not deleted by name.
    for p in tmp.iterdir():
        if re.fullmatch(r"brc-ui-build[0-9]*",p.name) and not p.is_symlink() and p.is_dir():
            try:count,_=path_counts(p,uid)
            except (OSError,ValueError):continue
            result["legacy_ui_roots"]+=1;result["legacy_ui_entries"]+=count
    for name in (".brc-home-minimal-stage",".brc-job-hardening-stage-20261213"):
        if os.path.lexists(home/name):result["legacy_stage_markers"]+=1
    result["workspace_roots_remaining"]=result["workspace_roots"]-result["removed_roots"]
    result["workspace_entries_remaining"]=result["workspace_entries"]-result["removed_entries"]
    result["stale_project_links_remaining"]=result["stale_project_links"]-result["removed_project_links"]
    result["review_required"]=bool(result["unmarked_roots"] or result["legacy_ui_roots"] or result["legacy_stage_markers"] or result["stale_project_links_remaining"])
    return result

def run(home,apply=False,now=None,state=None,project=None,user=None):
    account=pwd.getpwnam(user) if user else pwd.getpwuid(os.geteuid())
    uid=account.pw_uid
    if uid==0 or os.geteuid() not in (0,uid) or home.resolve()!=home or home.stat().st_uid!=uid:
        raise ValueError("cache owner required")
    prefix=["/usr/sbin/runuser","-u",account.pw_name,"--"] if os.geteuid()==0 else []
    def execute(args,timeout):
        return subprocess.run(prefix+list(map(str,args)),check=True,timeout=timeout,capture_output=True)
    now=time.time() if now is None else now
    state=(home/".brc").resolve() if state is None else Path(state).resolve()
    project=home/"better-remote-commander" if project is None else Path(project)
    if not state.is_relative_to(home) or state==home or not project.is_relative_to(home):
        raise ValueError("invalid state/project path")
    def locate(name):
        return state/name.removeprefix("@state/") if name.startswith("@state/") else home/name
    paths=[locate(name) for name,_,_ in POLICY]
    if busy(home,paths,project,uid):return {"skipped":"active development/cache references"}
    result={}
    uv=state/"bin/uv"
    for name,limit,kind in POLICY:
        p=locate(name)
        if not p.exists():continue
        size,modified=inventory(p,uid)
        due=eligible(size,modified,limit,now)
        row={"bytes":size,"due":due,"cleaned":False};result[name]=row
        if not due or not apply:continue
        if busy(home,paths,project,uid) or inventory(p,uid)!=(size,modified):
            row["skipped"]="activity changed";continue
        if kind in ("uv","managed-uv"):
            if not uv.is_file() or uv.is_symlink():
                row["skipped"]="uv unavailable";continue
            execute([uv,"cache","clean","--offline","--cache-dir",p],90)
            if kind=="managed-uv":
                for tool,module in (("serena-agent","serena"),("markitdown-mcp","markitdown")):
                    python=state/"plugins/uv/tools"/tool/"bin/python"
                    if python.exists():execute([python,"-B","-c","import "+module],40)
        else:
            if not shutil.rmtree.avoids_symlink_attacks:raise ValueError("unsafe removal")
            execute(["/usr/bin/rm","-rf","--one-file-system","--",p],90)
            if p.exists() or p.is_symlink():raise ValueError("cache removal incomplete")
        row["cleaned"]=True
    result["path_maintenance"]=maintain_paths(home,uid,project,now,apply,execute)
    return result
@contextlib.contextmanager
def held_locks(paths):
    with contextlib.ExitStack() as stack:
        for path in paths:
            fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC)
            stack.callback(os.close,fd)
            if not stat.S_ISREG(os.fstat(fd).st_mode):raise ValueError("unsafe lock")
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply",action="store_true")
    parser.add_argument("--state-dir",type=Path)
    parser.add_argument("--project",type=Path)
    parser.add_argument("--user")
    parser.add_argument("--lock",type=Path,action="append",default=[])
    args=parser.parse_args()
    home=Path(pwd.getpwnam(args.user).pw_dir) if args.user else Path.home()
    if args.apply and os.geteuid()==0 and not args.lock:
        raise SystemExit("Root cache cleanup requires deployment locks")
    try:
        with held_locks(args.lock):
            print(json.dumps(run(home,args.apply,state=args.state_dir,project=args.project,user=args.user),sort_keys=True))
    except BlockingIOError:
        print(json.dumps({"skipped":"deployment or maintenance lock busy"}))
