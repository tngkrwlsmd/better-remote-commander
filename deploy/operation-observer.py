#!/usr/bin/python3
"""Non-enforcing host observer: bounded risk metadata and agent process snapshots."""
import argparse
import collections
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import time

def sample(db, group, proc, now):
    # No command lines, environment, file contents, usernames or credentials.
    with sqlite3.connect(db.as_uri()+'?mode=ro', uri=True, timeout=1) as con:
        con.execute('PRAGMA query_only=ON')
        counts = {str(level): n for level,n in con.execute(
            'SELECT level,count(*) FROM operation_risk WHERE ts>=? GROUP BY level', ((now-86400)*1000,))}
        high, latest = con.execute('SELECT count(*),coalesce(max(id),0) FROM operation_risk WHERE level>=4 AND ts>=?', ((now-86400)*1000,)).fetchone()
        pending = con.execute('SELECT count(*) FROM operation_risk WHERE outcome=-1 AND ts>=? AND ts<?', ((now-86400)*1000,(now-1800)*1000)).fetchone()[0]
        recent = con.execute('SELECT coalesce(max(ts),0) FROM operation_risk').fetchone()[0]
    pids = set()
    truncated = False
    for index, path in enumerate(group.rglob('cgroup.procs')):
        if index>=64:
            truncated=True;break
        with path.open() as stream:
            for line in stream:
                if len(pids)>=256:
                    truncated=True;break
                if line.strip().isdigit():pids.add(int(line))
        if truncated:break
    categories=collections.Counter()
    tools={'sudo':'privilege','su':'privilege','systemctl':'service','service':'service','iptables':'network','nft':'network','rm':'deletion','shred':'deletion','dd':'disk','mkfs':'disk','wipefs':'disk','fdisk':'disk','parted':'disk','curl':'transfer','wget':'transfer','scp':'transfer','rsync':'transfer'}
    missed=0
    for pid in pids:
        try:
            exe=Path(os.readlink(proc/str(pid)/'exe')).name.split('.')[0]
            categories[tools.get(exe,'other')]+=1
        except FileNotFoundError:missed+=1
        except PermissionError:missed+=1
    return {'time':now,'complete':not truncated and not missed,'risk_24h':counts,'high_24h':high,'latest_high_id':latest,'result_unconfirmed_over_30m':pending,'latest_event_ms':recent,'process_sample':dict(categories),'sample_unavailable':missed,'sample_truncated':truncated}

def atomic(path,data):
    fd,tmp=tempfile.mkstemp(prefix='.observe-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f:json.dump(data,f,sort_keys=True);f.write('\n')
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def publish(path,data):
    # Only bounded aggregate metadata is shared with the web UI. The trusted
    # host state remains separate. The relay can write its own data volume.
    d=os.open(path.parent,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
    try:
        st=os.fstat(d)
        if st.st_uid!=0 or st.st_mode&0o022:raise PermissionError('unsafe snapshot directory')
        name='.status-'+os.urandom(12).hex()
        try:
            fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644,dir_fd=d)
            with os.fdopen(fd,'w') as f:
                os.fchmod(f.fileno(),0o644)
                json.dump(data,f,sort_keys=True);f.write('\n')
            os.replace(name,path.name,src_dir_fd=d,dst_dir_fd=d)
        finally:
            try:os.unlink(name,dir_fd=d)
            except FileNotFoundError:pass
    finally:os.close(d)

def kernel_snapshot(path,now):
    try:
        with path.open('rb') as f:raw=f.read(16385)
        if len(raw)>16384:return None
        data=json.loads(raw)
        if not isinstance(data,dict) or data.get('complete') is not True:return None
        ts=data.get('time');started=data.get('started');counts=data.get('counts')
        keys={'exec','open','read','write','unlink','rename'}
        if type(ts) is not int or type(started) is not int or not started<=ts<=now or now-ts>45:return None
        if not isinstance(counts,dict) or set(counts)!=keys or any(type(v) is not int or v<0 for v in counts.values()):return None
        return {'time':ts,'started':started,'complete':True,'counts':counts}
    except (OSError,ValueError,TypeError):return None

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--db',required=True,type=Path)
    p.add_argument('--state',required=True,type=Path)
    p.add_argument('--group',type=Path,default=Path('/sys/fs/cgroup/system.slice/brc-managed-agent.service'))
    p.add_argument('--publish',type=Path)
    p.add_argument('--kernel',type=Path,default=Path('/var/lib/brc-operation-events/last.json'))
    a=p.parse_args();now=int(time.time())
    old={}
    try:old=json.loads(a.state.read_text())
    except (OSError,ValueError):pass
    try:
        if not a.group.is_dir():raise FileNotFoundError('agent cgroup')
        result=sample(a.db,a.group,Path('/proc'),now)
    except (OSError,sqlite3.Error,ValueError) as exc:
        result={'time':now,'complete':False,'error':type(exc).__name__}
    result['kernel']=kernel_snapshot(a.kernel,now)
    if a.publish:
        try:publish(a.publish,result)
        except OSError:result['publish_error']=True;result['complete']=False
    atomic(a.state,result)
    if not result['complete']:
        print('operation observation incomplete',result.get('error','process sample incomplete'))
    elif result['latest_high_id']>old.get('latest_high_id',0):
        print('new high-risk request metadata observed; no action taken',result['high_24h'])
    return 0 if result['complete'] else 1

if __name__=='__main__':raise SystemExit(main())
