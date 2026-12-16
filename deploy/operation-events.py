#!/usr/bin/python3
"""Count selected kernel events in the agent cgroup. Never collect event payloads."""
import json, os, subprocess, time, tempfile, selectors
from pathlib import Path

GROUP='system.slice/brc-managed-agent.service'
CGROUP=Path('/sys/fs/cgroup')/GROUP
EVENTS={'sched:sched_process_exec':'exec','syscalls:sys_enter_openat':'open','syscalls:sys_enter_openat2':'open',
        'syscalls:sys_enter_read':'read','syscalls:sys_enter_write':'write',
        'syscalls:sys_enter_unlink':'unlink','syscalls:sys_enter_unlinkat':'unlink',
        'syscalls:sys_enter_rename':'rename','syscalls:sys_enter_renameat':'rename','syscalls:sys_enter_renameat2':'rename'}
STATE=Path('/var/lib/brc-operation-events/last.json')
def parse(line):
    parts=line.strip().split(',')
    if len(parts)<7 or parts[3] not in EVENTS:return None
    if parts[4]!=GROUP or not parts[1].isdigit() or float(parts[6])<99.99:raise ValueError('incomplete counter')
    return float(parts[0]),parts[3],int(parts[1])
def atomic(path,data):
    fd,tmp=tempfile.mkstemp(prefix='.events-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f:json.dump(data,f,sort_keys=True);f.write('\n')
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def main():
    started=int(time.time());totals={k:0 for k in set(EVENTS.values())}
    atomic(STATE,{'time':started,'started':started,'complete':False,'counts':totals})
    p=None
    try:
        inode=CGROUP.stat().st_ino
        p=subprocess.Popen(['/usr/bin/perf','stat','-I','10000','--no-big-num','-x',',','-a','-e',','.join(EVENTS),'-G',GROUP],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,bufsize=0,env={'LANG':'C','PATH':'/usr/bin:/bin','HOME':'/nonexistent'})
        assert p.stderr is not None
        sel=selectors.DefaultSelector();sel.register(p.stderr,selectors.EVENT_READ)
        buf=b'';batch={};interval=None;deadline=time.monotonic()+25
        while True:
            if time.monotonic()>deadline:raise TimeoutError('counter interval missing')
            if not sel.select(timeout=1):continue
            data=os.read(p.stderr.fileno(),4096)
            if not data:raise RuntimeError('counter process exited')
            buf+=data
            if len(buf)>16384:raise ValueError('counter line too long')
            while b'\n' in buf:
                line,buf=buf.split(b'\n',1);item=parse(line.decode('ascii','replace'))
                if item is None:continue
                tick,event,value=item
                if interval is None:interval=tick
                if tick!=interval or event in batch:raise ValueError('incomplete interval')
                batch[event]=value
                if len(batch)==len(EVENTS):
                    if CGROUP.stat().st_ino!=inode:raise RuntimeError('cgroup changed')
                    for e,n in batch.items():totals[EVENTS[e]]+=n
                    atomic(STATE,{'time':int(time.time()),'started':started,'complete':True,'counts':totals})
                    batch={};interval=None;deadline=time.monotonic()+25
    except (OSError,ValueError,RuntimeError,TimeoutError) as exc:
        atomic(STATE,{'time':int(time.time()),'started':started,'complete':False,'counts':totals})
        print('kernel observation incomplete:',type(exc).__name__,flush=True)
        return 1
    finally:
        if p is not None:
            p.terminate()
            try:p.wait(timeout=5)
            except subprocess.TimeoutExpired:p.kill();p.wait()
if __name__=='__main__':raise SystemExit(main())
