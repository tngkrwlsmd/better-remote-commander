#!/usr/bin/env python3
"""Guarded single-service deployment. Legacy relays without preflight fail closed."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import shutil
import stat
import sqlite3
import socket
import tempfile
import time
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]
WATCHDOG_LOCK = Path('/var/lib/brc-health-watchdog/lock')
BACKUPS = Path('/home/backups/brc-platform-deploy')
def service_paths(root):
    return {
        'brc': ('better-remote-commander-relay-1', 'relay', 'better-remote-commander',
                root/'docker-compose.override.yml', 8788, '/mcp'),
        'arc': ('arc-relay', 'phone', 'arc-gateways',
                root/'deploy/arc-gateway/compose.yml', 8889, '/arc/mcp'),
    }
SERVICES = service_paths(ROOT)
class Refused(RuntimeError):
    pass

def run(*args, timeout=30):
    p = subprocess.run(args, cwd=ROOT, text=True, capture_output=True, timeout=timeout)
    if p.returncode:
        # Never print composed environment variables, credentials, or raw tool output.
        raise Refused(f'{args[0]} {args[1]} failed (exit {p.returncode})')
    return p.stdout.strip()

def docker(*args, **kw):
    return run('docker', *args, **kw)

def git(*args):
    return run('git', '--no-optional-locks', '-c', f'safe.directory={ROOT}', *args)

def verify_release_inputs(service):
    # Deployment consumes a committed script and an immutable image. Other
    # development changes are not deployment inputs and remain untouched.
    if git('rev-parse','--show-toplevel') != str(ROOT):
        raise Refused('project root is not the repository root')
    expected = git('rev-parse','--verify','HEAD:deploy/deploy-platform.py')
    actual = git('hash-object','--no-filters','--',str(Path(__file__).resolve()))
    if actual != expected:
        raise Refused('use the committed deployment script (see operations guide)')
    if service == 'brc' and git('status','--porcelain','--','docker-compose.yml'):
        raise Refused('deployment Compose input has uncommitted changes')

def compose(service, *args):
    name, key, project, path, _, _ = SERVICES[service]
    files = ['--env-file', str(ROOT/'.env'), '-f', str(path)] if (ROOT/'.env').is_file() else ['-f', str(path)]
    if service == 'brc':
        files = ['-f', str(ROOT/'docker-compose.yml'), *files, '--profile', 'local']
    return docker('compose', '-p', project, *files, *args, timeout=100)

def inspect(name, image=False):
    return json.loads(docker(*(['image','inspect',name] if image else ['inspect',name])))[0]

def candidate(service, revision):
    if not re.fullmatch(r'[a-f0-9]{7,40}', revision):
        raise Refused('invalid Git revision')
    rev = git('rev-parse', '--verify', revision+'^{commit}')
    tree = git('rev-parse', rev+'^{tree}')
    tag = f'{service}-relay-local:git-{git("rev-parse","--short=12",rev)}'
    data = inspect(tag, True)
    labels = data['Config'].get('Labels') or {}
    if labels.get('org.opencontainers.image.revision') != rev or labels.get('io.brc.source.tree') != tree:
        raise Refused('candidate provenance mismatch')
    # Operations-only commits may follow an image build. Do not deploy stale application code.
    paths = ['packages/shared', 'packages/relay', 'packages/agent', 'package.json',
             'pnpm-lock.yaml','pnpm-workspace.yaml','.npmrc','tsconfig.base.json','patches',
             'deploy/arc-gateway/Dockerfile','deploy/arc-gateway/package.json',
             'deploy/arc-gateway/arc-relay.mjs','deploy/arc-gateway/mcp.mjs',
             'deploy/arc-gateway/reverse-hub.mjs','deploy/arc-gateway/status-snapshot.mjs',
             'deploy/arc-gateway/audit.mjs','deploy/arc-gateway/access-db.mjs','deploy/arc-gateway/android-tools.json']
    if git('diff','--name-only',rev,'HEAD','--',*paths):
        raise Refused('candidate does not match current application source')
    return tag, data['Id']

def image_line(source):
    lines = re.findall(r'^    image: ([^\s#]+)[ \t]*$', source, re.M)
    if len(lines) != 1:
        raise Refused('expected a single explicit Compose image')
    return lines[0]

def replace_image(source, tag):
    image_line(source)
    return re.sub(r'^    image: [^\s#]+[ \t]*$', '    image: '+tag, source, count=1, flags=re.M)

def arc_bridge_config(source):
    # Deliberately support only the known host-network configuration.
    old = '    network_mode: host\n'
    env = '    environment:\n'
    if source.count(old)!=1 or source.count(env)!=1 or 'ARC_RELAY_BIND:' in source or re.search(r'^    ports:',source,re.M):
        raise Refused('unexpected ARC network configuration; manual review required')
    return source.replace(old,'    ports:\n      - "127.0.0.1:8889:8889"\n',1).replace(
        env,env+'      ARC_RELAY_BIND: "0.0.0.0"\n',1)

def arc_host_port_config(source):
    """Move only the known bridge binding; keep the container listener and all secrets unchanged."""
    old = '    ports:\n      - "127.0.0.1:8889:8889"\n'
    new = '    ports:\n      - "127.0.0.1:8789:8889"\n'
    if source.count(old) != 1 or re.search(r'^    network_mode:', source, re.M):
        raise Refused('expected the known loopback ARC bridge on port 8889')
    tail = source.split(old, 1)[1]
    if (tail and not re.match(r'^    [A-Za-z_][A-Za-z0-9_-]*:', tail)) or len(re.findall(r'^    ports:', source, re.M)) != 1:
        raise Refused('unexpected additional ARC port; manual review required')
    return source.replace(old, new, 1)

def arc_private_admin_config(source):
    """Add only the ARC loopback operator port to the known independent deployment."""
    binding='    ports:\n    - 127.0.0.1:8789:3000\n'
    port="      ARC_RELAY_PORT: '3000'\n"
    if (source.count(binding)!=1 or source.count(port)!=1 or 'ARC_PRIVATE_ADMIN_PORT:' in source
            or 'ARC_BRC_ADMIN_ORIGIN:' not in source or 'ARC_AUTH_DB:' not in source
            or not re.match(r'^    [A-Za-z_][A-Za-z0-9_-]*:',source.split(binding,1)[1])):
        raise Refused('unexpected ARC configuration for private admin migration')
    return source.replace(binding,binding+'    - 127.0.0.1:8791:3001\n',1).replace(
        port,port+"      ARC_PRIVATE_ADMIN_PORT: '3001'\n",1)

def arc_host_port(state):
    """Validate the actual container's host binding (including restoration of legacy images)."""
    if state.get('HostConfig', {}).get('NetworkMode') == 'host':
        return 8889
    ports = state.get('NetworkSettings', {}).get('Ports', {})
    bindings = None
    for internal in ('3000/tcp', '8889/tcp'):
        candidate_bindings = ports.get(internal)
        if candidate_bindings is not None:
            if bindings is not None:
                raise Refused('ARC must expose a single internal port')
            bindings = candidate_bindings
    if not isinstance(bindings, list) or len(bindings) != 1:
        raise Refused('ARC internal TCP 3000/8889 must have exactly one host binding')
    binding = bindings[0]
    if not isinstance(binding, dict) or binding.get('HostIp') != '127.0.0.1':
        raise Refused('ARC port must be published on host loopback only')
    port = binding.get('HostPort')
    if port not in ('8889', '8789'):
        raise Refused('unexpected ARC host port')
    return int(port)

def check_arc_port_free():
    # The actual Compose recreation remains the final collision check.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        try: listener.bind(('127.0.0.1', 8789))
        except OSError as exc: raise Refused('ARC target port 8789 is not available') from exc

def atomic_write(path, content):
    old = path.stat()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            os.fchmod(f.fileno(), old.st_mode & 0o777)
            os.fchown(f.fileno(), old.st_uid, old.st_gid)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
            os.replace(tmp,path)
        finally:
            tmp.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_RDONLY)
    try: os.fsync(fd)
    finally: os.close(fd)

def socket_available(name):
    try:
        docker('exec',name,'test','-S','/tmp/relay-maintenance.sock')
        return True
    except Refused:
        return False

def control(name, cmd):
    js = """const net=require('node:net');let b='';
const s=net.connect('/tmp/relay-maintenance.sock');
s.setTimeout(10000,()=>{s.destroy();process.exit(1)});
s.on('connect',()=>s.write(process.argv[1]+'\\n'));
s.on('data',c=>{b+=c;if(b.length>8192)s.destroy()});
s.on('end',()=>console.log(b));s.on('error',()=>process.exit(1));"""
    return json.loads(docker('exec',name,'node','-e',js,cmd,timeout=15))

class WorkNotIdle(Refused):
    pass

def check_preflight(result, offline_review=''):
    fields = ('pending','activeJobs','unknownDevices','offlineDevices')
    for field in fields:
        if type(result.get(field)) is not int or result[field] < 0:
            raise Refused('missing or invalid preflight field: '+field)
    if result.get('ready') is not True or any(result[k] for k in fields[:3]):
        counts = ', '.join(f'{field}={result[field]}' for field in fields)
        raise WorkNotIdle('work not idle: '+counts)
    if result['offlineDevices']:
        print(f"Offline devices: {result['offlineDevices']} (local work not observable; relay-only deployment permitted)",flush=True)

def verify_arc_admin(state,public_port):
    import http.client
    bindings=state['NetworkSettings']['Ports'].get('3001/tcp')
    if bindings != [{'HostIp':'127.0.0.1','HostPort':'8791'}]:
        raise Refused('unexpected private ARC admin binding')
    for port,expected in [(public_port,403),(8791,302)]:
        conn=http.client.HTTPConnection('127.0.0.1',port,timeout=3)
        try:
            conn.request('GET','/arc/admin')
            response=conn.getresponse()
            if response.status!=expected or (port==8791 and not (response.getheader('Location') or '').startswith('/arc/auth/login?')):
                raise Refused('ARC admin listener verification failed')
        finally:
            conn.close()

def ready(service, expected, seconds=65):
    name, _, _, _, port, endpoint = SERVICES[service]
    until = time.monotonic()+seconds
    while time.monotonic()<until:
        try:
            state=inspect(name)
            if state['Image'] != expected:
                raise Refused('unexpected running image')
            if state['State'].get('Health',{}).get('Status') == 'healthy':
                port = arc_host_port(state) if service == 'arc' else port
                def status(path):
                    try:
                        with urllib.request.urlopen(f'http://127.0.0.1:{port}{path}',timeout=3) as r:
                            return r.status
                    except urllib.error.HTTPError as e:
                        return e.code
                if status('/health') == 200 and status('/ready') == 200 and status(endpoint) == 401:
                    if service=='arc' and 'ARC_PRIVATE_ADMIN_PORT=3001' in state.get('Config',{}).get('Env',[]):
                        verify_arc_admin(state,port)
                    return
        except (Refused,OSError,ValueError,subprocess.SubprocessError):
            pass
        time.sleep(2)
    raise Refused('health or endpoint verification failed')

def save_logs(name, path):
    with path.open('wb') as f:
        p=subprocess.run(['docker','logs','--timestamps',name],stdout=f,stderr=subprocess.STDOUT,timeout=30)
        if p.returncode: raise Refused('could not preserve container logs')

def backup_db(directory):
    name=SERVICES['brc'][0]
    remote='/tmp/deploy-backup-'+uuid.uuid4().hex+'.sqlite'
    js="""import {DatabaseSync,backup} from 'node:sqlite';
const d=new DatabaseSync('/data/relay.sqlite',{readOnly:true,timeout:1000});
try{await backup(d,process.argv[1]);}finally{d.close();}
const b=new DatabaseSync(process.argv[1],{readOnly:true});
try{if(b.prepare('PRAGMA quick_check').get().quick_check!=='ok')process.exitCode=1;}finally{b.close();}"""
    target=directory/'relay.sqlite'
    try:
        docker('exec',name,'node','--input-type=module','-e',js,remote,timeout=30)
        # Docker cp cannot reliably access files in the running container's tmpfs.
        # Stream bytes directly into a private file, not through text or command logs.
        with target.open('xb') as out:
            p=subprocess.run(['docker','exec',name,'cat',remote],stdout=out,stderr=subprocess.DEVNULL,timeout=30)
            if p.returncode:raise Refused('database backup transfer failed')
            out.flush()
            os.fsync(out.fileno())
        target.chmod(0o600)
        db=sqlite3.connect(target.as_uri()+'?mode=ro',uri=True)
        try:
            if db.execute('PRAGMA quick_check').fetchone()[0]!='ok' or db.execute('PRAGMA foreign_key_check').fetchone():
                raise Refused('transferred database backup failed integrity check')
        finally:db.close()
        (directory/'relay.sqlite.sha256').write_text(hashlib.sha256(target.read_bytes()).hexdigest()+'\n')
    finally:
        docker('exec',name,'rm','-f',remote)

def verified_backup_record(directory, service):
    """Accept only an intact, private backup of the known deployment format."""
    if directory.parent != BACKUPS or not re.fullmatch(re.escape(service)+r'-[a-z0-9_]{8}',directory.name):
        raise Refused('unexpected backup path')
    ds=directory.lstat()
    if not stat.S_ISDIR(ds.st_mode) or ds.st_uid!=os.geteuid() or ds.st_mode & 0o077:
        raise Refused('backup directory is not private')
    allowed={'compose.original','images.json','relay.sqlite','relay.sqlite.sha256','relay.sqlite-shm',
             'relay.sqlite-wal','before.log','stopped.log','after.log','retention.json'}
    entries={p.name for p in directory.iterdir()}
    if not {'compose.original','images.json','relay.sqlite','relay.sqlite.sha256','after.log'}<=entries or entries-allowed:
        raise Refused('unknown or incomplete backup contents')
    for p in directory.iterdir():
        st=p.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1:
            raise Refused('unexpected backup file')
    wal=directory/'relay.sqlite-wal'
    if wal.exists() and wal.stat().st_size:
        raise Refused('backup has an unapplied WAL')
    db=directory/'relay.sqlite'
    digest=hashlib.sha256(db.read_bytes()).hexdigest()
    if digest!=(directory/'relay.sqlite.sha256').read_text().strip():
        raise Refused('backup hash mismatch')
    with contextlib.closing(sqlite3.connect(db.as_uri()+'?mode=ro&immutable=1',uri=True)) as con:
        if con.execute('PRAGMA quick_check').fetchone()[0]!='ok':
            raise Refused('backup integrity check failed')
    images=json.loads((directory/'images.json').read_text())
    for k in ('old','new'):
        if not re.fullmatch(r'sha256:[0-9a-f]{64}',images.get(k,'')):
            raise Refused('unknown backup image identity')
    return {'schema':1,'service':service,'old':images['old'],'new':images['new'],
            'dbSha256':digest,'composeSha256':hashlib.sha256((directory/'compose.original').read_bytes()).hexdigest()}

def rotate_verified_backups(service, directory, new_id):
    # Only successful, explicitly marked deployments enter retention. Never
    # remove legacy/unmarked or failed backups, and keep two verified generations.
    current=verified_backup_record(directory,service)
    if current['new']!=new_id:raise Refused('backup does not match deployed image')
    current['verifiedAt']=time.time_ns()
    with (directory/'retention.json').open('x') as f:
        json.dump(current,f,sort_keys=True)
    prior=[]
    for p in BACKUPS.iterdir():
        if p==directory or not p.name.startswith(service+'-') or p.is_symlink():continue
        try:
            actual=verified_backup_record(p,service)
            saved=json.loads((p/'retention.json').read_text())
            stamp=saved.pop('verifiedAt')
            if type(stamp) is not int or stamp<=0 or saved!=actual:continue
            prior.append((stamp,p))
        except (OSError,ValueError,KeyError,TypeError,sqlite3.Error,Refused):
            continue
    for _,p in sorted(prior,reverse=True)[1:]:
        shutil.rmtree(p)
        if p.exists():raise Refused('backup cleanup incomplete')
        print('removed superseded verified backup:',p,flush=True)

@contextlib.contextmanager
def locked(path):
    with path.open('a') as f:
        try: fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise Refused('concurrent build, deployment or watchdog: '+path.name)
        yield

def assess(service, revision):
    name,key,project,path,_,_=SERVICES[service]
    if not path.is_file() or path.is_symlink():
        raise Refused('private local Compose configuration is missing or not a regular file; see deploy/ORACLE-OPERATIONS.md')
    if git('ls-files','--',str(path.relative_to(ROOT))):
        raise Refused('private local Compose configuration must not be tracked in Git')
    tag,new_id=candidate(service,revision)
    old=inspect(name)
    config=path.read_text()
    old_tag=image_line(config)
    problems=[]
    if not old['State']['Running'] or old['State'].get('Health',{}).get('Status')!='healthy':
        problems.append('running service is not healthy')
    if old['Image']==new_id:
        problems.append('candidate is already running')
    if inspect(old_tag,True)['Id']!=old['Image']:
        problems.append('Compose image differs from running image')
    cfg_hash=compose(service,'config','--hash',key).split()
    if len(cfg_hash)!=2 or cfg_hash[0]!=key or cfg_hash[1]!=old['Config']['Labels'].get('com.docker.compose.config-hash'):
        problems.append('Compose configuration differs from running configuration; exact rollback not established')
    if not socket_available(name):
        problems.append('legacy running relay has no maintenance socket; work state unknown')
    return tag,new_id,old,config,problems

def wait_for_idle(name, offline_review, attempts=4):
    # A failed valid prepare response releases the relay's drain automatically.
    # Retry transient work/agent delays, never infer readiness from a timeout.
    for attempt in range(1, attempts+1):
        try:
            check_preflight(control(name,'prepare'),offline_review)
            return
        except WorkNotIdle as exc:
            print(f'preflight {attempt}/{attempts}: {exc}',flush=True)
            if attempt == attempts:
                raise
            time.sleep(3)

def safe_stop(name, offline_review, expected=None):
    current=inspect(name)
    if expected is not None and current['Id']!=expected:
        raise Refused('container changed during deployment')
    name=current['Id']
    if current['State']['Running']:
        wait_for_idle(name,offline_review)
        if control(name,'status').get('prepared') is not True:
            raise Refused('maintenance lease not held')
        docker('stop','--time','10',name,timeout=20)
    stopped=inspect(name)['State']
    if stopped['Running'] or stopped['ExitCode']!=0 or stopped['OOMKilled']:
        raise Refused('container did not exit normally')

def apply(service, revision, offline_review, arc_bridge=False, arc_port_8789=False, arc_private_admin=False):
    if arc_private_admin and (service!='arc' or arc_bridge or arc_port_8789):
        raise Refused('ARC admin migration must be separate')
    if (arc_bridge or arc_port_8789) and service!='arc':
        raise Refused('network migration is ARC only')
    if arc_bridge and arc_port_8789:
        raise Refused('migrate legacy host networking separately before moving the port')
    name,key,_,path,_,_=SERVICES[service]
    if os.geteuid()!=0: raise Refused('apply requires root for the existing watchdog lock')
    verify_release_inputs(service)
    with locked(Path(git('rev-parse','--path-format=absolute','--git-common-dir'))/'brc-platform-build.lock'),locked(WATCHDOG_LOCK):
        verify_release_inputs(service)
        tag,new_id,old,config,problems=assess(service,revision)
        if problems:raise Refused('; '.join(problems))
        if arc_port_8789:
            if arc_host_port(old) != 8889:
                raise Refused('ARC does not use the expected legacy host port')
            arc_host_port_config(config)
            check_arc_port_free()
        if arc_private_admin:
            arc_private_admin_config(config)
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
                listener.bind(('127.0.0.1',8791))
        BACKUPS.mkdir(mode=0o700,parents=True,exist_ok=True)
        directory=Path(tempfile.mkdtemp(prefix=service+'-',dir=BACKUPS))
        original=path.read_bytes()
        migrated=arc_bridge_config(config) if arc_bridge else arc_host_port_config(config) if arc_port_8789 else arc_private_admin_config(config) if arc_private_admin else config
        new_config=replace_image(migrated,tag)
        (directory/'compose.original').write_bytes(original)
        (directory/'images.json').write_text(json.dumps({'old':old['Image'],'new':new_id,'offlineReview':offline_review}))
        print('protected backup:',directory,flush=True)
        save_logs(old['Id'],directory/'before.log')
        backup_db(directory)
        changed=False
        try:
            if path.read_bytes()!=original or inspect(name)['Id']!=old['Id']:
                raise Refused('configuration or container changed after backup')
            safe_stop(name,offline_review,old['Id'])
            save_logs(old['Id'],directory/'stopped.log')
            atomic_write(path,new_config.encode())
            changed=True
            compose(service,'up','-d','--no-build','--pull','never','--force-recreate','--no-deps',key)
            ready(service,new_id)
            save_logs(name,directory/'after.log')
            print('new image and health verified; authenticated device validation remains required')
        except Exception:
            # Do not interrupt a newly admitted operation just to force rollback.
            if changed:
                try:
                    current=inspect(name)
                except Refused:
                    # Distinguish an absent container from a failed Docker query.
                    if docker('ps','-a','--filter','name=^/'+name+'$','--format','{{.ID}}'):
                        raise Refused('rollback blocked: container state unavailable')
                    current=None
                if current:
                    if current['Image'] not in (old['Image'],new_id):
                        raise Refused('rollback blocked: another deployment replaced the container')
                    save_logs(current['Id'],directory/'failed.log')
                    if current['State']['Running']:
                        try:safe_stop(name,offline_review,current['Id'])
                        except Exception:
                            if socket_available(name):
                                try:control(name,'resume')
                                except Exception:pass
                            raise Refused('rollback blocked: new relay work state or termination is unsafe; configuration retained')
                atomic_write(path,original)
                compose(service,'up','-d','--no-build','--pull','never','--force-recreate','--no-deps',key)
                ready(service,old['Image'])
                print('previous image restored and health verified',flush=True)
            else:
                current=inspect(name)
                if current['Id']!=old['Id']:
                    raise Refused('recovery blocked: another deployment replaced the container')
                if not current['State']['Running']:
                    docker('start',name)
                    ready(service,old['Image'])
                elif socket_available(name):
                    try:control(name,'resume')
                    except Exception:pass
            raise
        # Retention is deliberately outside rollback handling: cleanup failure
        # cannot roll back an otherwise healthy deployment.
        try:
            rotate_verified_backups(service,directory,new_id)
        except (OSError,ValueError,KeyError,TypeError,sqlite3.Error,Refused) as exc:
            print('backup retention incomplete; preserved remaining recovery data:',str(exc),flush=True)

def request_storage_maintenance():
    if not (Path('/usr/local/libexec/brc-image-retention.py').is_file()
            and Path('/etc/systemd/system/brc-storage-maintenance.service').is_file()):
        return
    try:
        subprocess.run(['systemctl','start','--no-block','brc-storage-maintenance.service'],
                       check=True,capture_output=True,timeout=15)
    except (OSError,subprocess.SubprocessError):
        print('Verified deployment retained; storage maintenance could not be scheduled.',flush=True)

def main():
    global ROOT, SERVICES
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('service',choices=SERVICES)
    p.add_argument('revision')
    p.add_argument('--apply',action='store_true')
    p.add_argument('--project-root',type=Path,help='repository path when using a committed script copy')
    p.add_argument('--arc-private-admin',action='store_true',help='add independent ARC admin listener on loopback 8791')
    p.add_argument('--arc-bridge',action='store_true',help='migrate the known ARC host network to loopback-published bridge with guarded rollback')
    p.add_argument('--arc-port-8789',action='store_true',help='move the known ARC loopback bridge from 8889 to 8789; requires coordinated ingress maintenance')
    p.add_argument('--offline-reviewed',default='',help='optional operator note about offline devices (audit only)')
    args=p.parse_args()
    if args.project_root is not None:
        ROOT=args.project_root.resolve()
        SERVICES=service_paths(ROOT)
    try:
        if (args.arc_bridge or args.arc_port_8789) and args.service!='arc':
            raise Refused('network migration is ARC only')
        if args.arc_bridge and args.arc_port_8789:
            raise Refused('migrate legacy host networking separately before moving the port')
        if args.arc_private_admin and (args.service!='arc' or args.arc_bridge or args.arc_port_8789):
            raise Refused('ARC admin migration must be separate')
        if args.apply:
            apply(args.service,args.revision,args.offline_reviewed,args.arc_bridge,args.arc_port_8789,args.arc_private_admin)
            request_storage_maintenance()
        else:
            verify_release_inputs(args.service)
            tag,_,old,config,problems=assess(args.service,args.revision)
            if args.arc_private_admin:
                arc_private_admin_config(config)
            if args.arc_bridge:
                if args.service!='arc':raise Refused('bridge migration is ARC only')
                arc_bridge_config(config)
            if args.arc_port_8789:
                if arc_host_port(old) != 8889:
                    raise Refused('ARC does not use the expected legacy host port')
                arc_host_port_config(config)
                check_arc_port_free()
            print(json.dumps({'candidate':tag,'eligible':not problems,'blockers':problems},ensure_ascii=False))
            if problems:return 2
    except (Refused,OSError,ValueError,subprocess.SubprocessError) as exc:
        print('Deployment stopped:',exc)
        return 1
    return 0
if __name__=='__main__':
    os.umask(0o077)
    raise SystemExit(main())
