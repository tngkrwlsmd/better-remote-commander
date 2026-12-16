#!/usr/bin/python3
"""Count selected kernel events in the agent cgroup without collecting payloads."""
import ctypes, json, os, platform, struct, tempfile, time
from pathlib import Path

CGROUP=Path('/sys/fs/cgroup/system.slice/brc-managed-agent.service')
TRACE=Path('/sys/kernel/tracing/events')
CPU_ONLINE=Path('/sys/devices/system/cpu/online')
EVENTS={'sched:sched_process_exec':'exec','syscalls:sys_enter_openat':'open','syscalls:sys_enter_openat2':'open',
        'syscalls:sys_enter_read':'read','syscalls:sys_enter_write':'write',
        'syscalls:sys_enter_unlink':'unlink','syscalls:sys_enter_unlinkat':'unlink',
        'syscalls:sys_enter_rename':'rename','syscalls:sys_enter_renameat':'rename','syscalls:sys_enter_renameat2':'rename'}
STATE=Path('/var/lib/brc-operation-events/last.json')

def cpus(text):
    result=set()
    for part in text.strip().split(','):
        a,sep,b=part.partition('-');start=int(a);end=int(b) if sep else start
        if not 0<=start<=end<256:raise ValueError('unsupported CPU range')
        result.update(range(start,end+1))
    if not result:raise ValueError('no online CPU')
    return sorted(result)

def attribute(event):
    # Linux perf_event_attr version 0 (64 bytes), count-only tracepoint.
    # read_format requests count, time_enabled, time_running. No sample buffer.
    return struct.pack('=IIQQQQQ',2,64,event,0,0,3,0)+bytes(16)

def counter(fd):
    value,enabled,running=struct.unpack('=QQQ',os.read(fd,24))
    if enabled!=running:raise ValueError('counter not continuously scheduled')
    return value

def atomic(path,data):
    fd,tmp=tempfile.mkstemp(prefix='.events-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f:json.dump(data,f,sort_keys=True);f.write('\n')
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def main():
    started=int(time.time());totals={k:0 for k in set(EVENTS.values())};fds=[];cg=None
    atomic(STATE,{'time':started,'started':started,'complete':False,'counts':totals})
    try:
        if platform.machine()!='x86_64':raise ValueError('unsupported kernel ABI')
        cpu_list=cpus(CPU_ONLINE.read_text())
        cg=os.open(CGROUP,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        inode=os.fstat(cg).st_ino
        libc=ctypes.CDLL(None,use_errno=True);libc.syscall.restype=ctypes.c_long
        for event,name in EVENTS.items():
            group,trace=event.split(':');eid=int((TRACE/group/trace/'id').read_text())
            for cpu in cpu_list:
                attr=ctypes.create_string_buffer(attribute(eid))
                # x86_64 perf_event_open; PID_CGROUP | FD_CLOEXEC.
                fd=libc.syscall(298,ctypes.byref(attr),cg,cpu,-1,12)
                if fd<0:raise OSError(ctypes.get_errno(),'counter open failed')
                fds.append((fd,name))
        while True:
            time.sleep(10)
            if CGROUP.stat().st_ino!=inode or cpus(CPU_ONLINE.read_text())!=cpu_list:raise RuntimeError('cgroup or CPU set changed')
            batch={k:0 for k in totals}
            for fd,name in fds:batch[name]+=counter(fd)
            totals=batch
            atomic(STATE,{'time':int(time.time()),'started':started,'complete':True,'counts':totals})
    except (OSError,ValueError,RuntimeError,struct.error) as exc:
        atomic(STATE,{'time':int(time.time()),'started':started,'complete':False,'counts':totals})
        print('kernel observation incomplete:',type(exc).__name__,getattr(exc,'errno',None),flush=True)
        return 1
    finally:
        for fd,_ in fds:os.close(fd)
        if cg is not None:os.close(cg)
if __name__=='__main__':raise SystemExit(main())
