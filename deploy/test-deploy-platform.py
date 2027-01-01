import importlib.util
from pathlib import Path
import tempfile
import hashlib
import json
import sqlite3
import subprocess
import shutil
import unittest
from unittest.mock import patch
from contextlib import nullcontext

spec=importlib.util.spec_from_file_location('platform_deploy',Path(__file__).with_name('deploy-platform.py'))
d=importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)

class Deployment(unittest.TestCase):
    def test_maintenance_is_scheduled_only_when_installed(self):
        with patch.object(d.Path,'is_file',return_value=False),patch.object(d.subprocess,'run') as run:
            d.request_storage_maintenance()
            run.assert_not_called()
        with patch.object(d.Path,'is_file',return_value=True),patch.object(d.subprocess,'run') as run:
            d.request_storage_maintenance()
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0],['systemctl','start','--no-block','brc-storage-maintenance.service'])

    def test_deployment_inputs_ignore_unrelated_development_changes(self):
        def git(*args):
            if args == ('rev-parse','--show-toplevel'):return str(d.ROOT)
            if args[:2] == ('rev-parse','--verify'):return 'fixture'
            if args[0] == 'hash-object':return 'fixture'
            if args == ('status','--porcelain','--','docker-compose.yml'):return ''
            self.fail(f'unexpected Git call: {args}')
        with patch.object(d,'git',side_effect=git):
            d.verify_release_inputs('brc')
        with patch.object(d,'git',side_effect=[str(d.ROOT),'fixture','other']):
            with self.assertRaisesRegex(d.Refused,'committed deployment script'):
                d.verify_release_inputs('brc')
        with patch.object(d,'git',side_effect=[str(d.ROOT),'fixture','fixture',' M docker-compose.yml']):
            with self.assertRaisesRegex(d.Refused,'Compose input'):
                d.verify_release_inputs('brc')

    def test_real_repository_preserves_dirty_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            (root/'deploy').mkdir()
            script=root/'deploy/deploy-platform.py'
            shutil.copyfile(d.__file__,script)
            (root/'docker-compose.yml').write_text('services: {}\n')
            (root/'application.txt').write_text('committed')
            def git(*args):
                return subprocess.run(['git',*args],cwd=root,check=True,capture_output=True)
            git('init','-q')
            git('add','.')
            git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture')
            (root/'application.txt').write_text('local modification')
            (root/'untracked.txt').write_text('untracked')
            before=git('status','--porcelain').stdout
            self.assertTrue(before)
            with patch.object(d,'ROOT',root),patch.object(d,'__file__',str(script)):
                d.verify_release_inputs('brc')
                self.assertEqual(git('status','--porcelain').stdout,before)
                script.write_text('uncommitted script')
                with self.assertRaisesRegex(d.Refused,'committed deployment script'):
                    d.verify_release_inputs('brc')
                git('restore','deploy/deploy-platform.py')
                (root/'docker-compose.yml').write_text('changed')
                with self.assertRaisesRegex(d.Refused,'Compose input'):
                    d.verify_release_inputs('brc')

    def test_transient_work_rechecked_without_stopping_early(self):
        good=dict(ready=True,pending=0,activeJobs=0,unknownDevices=0,offlineDevices=0)
        busy=dict(good,ready=False,unknownDevices=1)
        with patch.object(d,'control',side_effect=[busy,good]) as control,patch.object(d.time,'sleep'):
            d.wait_for_idle('fixture','')
            self.assertEqual(control.call_count,2)
        with patch.object(d,'control',return_value=busy) as control,patch.object(d.time,'sleep'):
            with self.assertRaisesRegex(d.Refused,'unknownDevices=1'):
                d.wait_for_idle('fixture','')
            self.assertEqual(control.call_count,4)
        with patch.object(d,'control',return_value={'ready':False}) as control,patch.object(d.time,'sleep'):
            with self.assertRaises(d.Refused):
                d.wait_for_idle('fixture','')
            control.assert_called_once()

    def test_preflight_requires_known_idle_counts(self):
        good=dict(ready=True,pending=0,activeJobs=0,unknownDevices=0,offlineDevices=0)
        d.check_preflight(good)
        for key in ('pending','activeJobs','unknownDevices'):
            with self.subTest(key=key),self.assertRaises(d.Refused):
                d.check_preflight(dict(good,**{key:1}))
        with self.assertRaises(d.Refused):d.check_preflight({'ready':True})
        d.check_preflight(dict(good,offlineDevices=2))
        for value in (-1, None, True, '2'):
            with self.subTest(offlineDevices=value),self.assertRaises(d.Refused):
                d.check_preflight(dict(good,offlineDevices=value))
        with self.assertRaises(d.Refused):
            d.check_preflight(dict(good,offlineDevices=2,activeJobs=1))

    def test_rejects_missing_or_tracked_private_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            path=root/'compose.yml'
            services={'arc':('fixture','phone','fixture',path,0,'/mcp')}
            with patch.object(d,'ROOT',root),patch.object(d,'SERVICES',services),patch.object(d,'candidate') as candidate:
                with self.assertRaisesRegex(d.Refused,'missing'):d.assess('arc','1234567')
                candidate.assert_not_called()
                path.write_text('services:\n  phone:\n    image: old\n')
                with patch.object(d,'git',return_value='compose.yml'):
                    with self.assertRaisesRegex(d.Refused,'must not be tracked'):d.assess('arc','1234567')
                candidate.assert_not_called()

    def test_image_update_preserves_config(self):
        self.assertEqual(d.replace_image('services:\n  relay:\n    image: old\n    stop_grace_period: 60s\n','new'),
                         'services:\n  relay:\n    image: new\n    stop_grace_period: 60s\n')
        with self.assertRaises(d.Refused):d.replace_image('services:\n','new')

    def test_private_arc_listener(self):
        source=("    ports:\n    - 127.0.0.1:8789:3000\n    environment:\n"
                "      ARC_RELAY_PORT: '3000'\n      ARC_AUTH_DB: /run/db\n      ARC_BRC_ADMIN_ORIGIN: https://example.test:8443\n")
        updated=d.arc_private_admin_config(source)
        self.assertEqual(updated.replace('    - 127.0.0.1:8791:3001\n','').replace("      ARC_PRIVATE_ADMIN_PORT: '3001'\n",''),source)
        for invalid in [updated,source.replace('127.0.0.1','0.0.0.0'),source.replace('ARC_AUTH_DB','OTHER')]:
            with self.assertRaises(d.Refused):d.arc_private_admin_config(invalid)
        with self.assertRaises(d.Refused):d.verify_arc_admin({'NetworkSettings':{'Ports':{}}},8789)

    def test_arc_bridge_config_preserves_other_settings(self):
        old='services:\n  phone:\n    image: old\n    network_mode: host\n    environment:\n      ARC_AUTH_SOCKET: /run/arc-auth/auth.sock\n'
        new=d.arc_bridge_config(old)
        self.assertNotIn('network_mode:',new)
        self.assertIn('127.0.0.1:8889:8889',new)
        self.assertIn('ARC_RELAY_BIND: "0.0.0.0"',new)
        self.assertIn('ARC_AUTH_SOCKET: /run/arc-auth/auth.sock',new)
        for invalid in (new,old+'    ports:\n',old+'    network_mode: host\n'):
            with self.assertRaises(d.Refused):d.arc_bridge_config(invalid)

    def test_arc_host_port_migration_preserves_config_and_rejects_unknowns(self):
        old='services:\n  phone:\n    image: old\n    ports:\n      - "127.0.0.1:8889:8889"\n    environment:\n      ARC_AUTH_SOCKET: /run/arc-auth/auth.sock\n'
        new=d.arc_host_port_config(old)
        self.assertEqual(new,old.replace('127.0.0.1:8889:8889','127.0.0.1:8789:8889'))
        for invalid in (new,old.replace('127.0.0.1','0.0.0.0'),old.replace('    environment:','      - "8787:8889"\n    environment:'),old+'    network_mode: host\n'):
            with self.subTest(invalid=invalid),self.assertRaises(d.Refused):
                d.arc_host_port_config(invalid)

    def test_arc_host_port_detects_old_new_and_rejects_public_bindings(self):
        self.assertEqual(d.arc_host_port({'HostConfig':{'NetworkMode':'host'}}),8889)
        for internal in ('3000/tcp','8889/tcp'):
            for port in ('8889','8789'):
                fixture={'NetworkSettings':{'Ports':{internal:[{'HostIp':'127.0.0.1','HostPort':port}]}}}
                self.assertEqual(d.arc_host_port(fixture),int(port))
        for bindings in (None,[],[{'HostIp':'0.0.0.0','HostPort':'8789'}],[{'HostIp':'127.0.0.1','HostPort':'8790'}],[{'HostIp':'127.0.0.1','HostPort':'8789'}]*2):
            with self.subTest(bindings=bindings),self.assertRaises(d.Refused):
                d.arc_host_port({'NetworkSettings':{'Ports':{'8889/tcp':bindings}}})

    def test_arc_readiness_uses_running_container_host_port(self):
        for internal, port in (('3000/tcp','8789'),('8889/tcp','8889'),('8889/tcp','8789')):
            seen=[]
            state={'Image':'verified','State':{'Health':{'Status':'healthy'}},'NetworkSettings':{'Ports':{internal:[{'HostIp':'127.0.0.1','HostPort':port}]}}}
            class Response:
                def __init__(self,status):self.status=status
                def __enter__(self):return self
                def __exit__(self,*args):pass
            def urlopen(url,timeout):
                seen.append(url)
                return Response(401 if url.endswith('/arc/mcp') else 200)
            with patch.object(d,'inspect',return_value=state),patch.object(d.urllib.request,'urlopen',side_effect=urlopen):
                d.ready('arc','verified')
            self.assertEqual(seen,[f'http://127.0.0.1:{port}'+path for path in ('/health','/ready','/arc/mcp')])

    def test_arc_target_port_collision_is_refused(self):
        with patch.object(d.socket,'socket') as socket:
            socket.return_value.__enter__.return_value.bind.side_effect=OSError('busy')
            with self.assertRaisesRegex(d.Refused,'8789 is not available'):
                d.check_arc_port_free()

    def test_refuses_changed_container_before_stop(self):
        with patch.object(d,'inspect',return_value={'Id':'replacement'}),patch.object(d,'docker') as docker:
            with self.assertRaises(d.Refused):d.safe_stop('container','','old')
            docker.assert_not_called()

    def test_refuses_unsafe_work_before_stop(self):
        with patch.object(d,'inspect',return_value={'Id':'old','State':{'Running':True}}),patch.object(d,'control',return_value={'ready':False}),patch.object(d,'docker') as docker:
            with self.assertRaises(d.Refused):d.safe_stop('container','','old')
            docker.assert_not_called()

    def test_shared_lock_refuses_concurrent_deployment(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'lock'
            with d.locked(path):
                with self.assertRaises(d.Refused),d.locked(path):pass

    def test_retention_keeps_two_verified_and_protects_unmarked_or_changed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            new='sha256:'+'a'*64
            old='sha256:'+'b'*64
            def fixture(name):
                p=root/name
                p.mkdir(mode=0o700)
                (p/'compose.original').write_text('services:\n  relay:\n    image: previous\n')
                (p/'images.json').write_text(json.dumps({'old':old,'new':new}))
                with sqlite3.connect(p/'relay.sqlite') as c:
                    c.execute('CREATE TABLE fixture(x)')
                (p/'relay.sqlite.sha256').write_text(hashlib.sha256((p/'relay.sqlite').read_bytes()).hexdigest())
                (p/'after.log').write_text('ok')
                return p
            with patch.object(d,'BACKUPS',root):
                unknown=fixture('brc-unknown0')
                first=fixture('brc-first000')
                second=fixture('brc-second00')
                third=fixture('brc-third000')
                d.rotate_verified_backups('brc',first,new)
                d.rotate_verified_backups('brc',second,new)
                d.rotate_verified_backups('brc',third,new)
                self.assertFalse(first.exists())
                self.assertTrue(second.exists())
                self.assertTrue(third.exists())
                self.assertTrue(unknown.exists())
                (second/'compose.original').write_text('changed')
                fourth=fixture('brc-fourth00')
                fifth=fixture('brc-fifth000')
                d.rotate_verified_backups('brc',fourth,new)
                d.rotate_verified_backups('brc',fifth,new)
                self.assertTrue(second.exists())
                self.assertFalse(third.exists())
                self.assertTrue(fourth.exists())
                self.assertTrue(fifth.exists())
                self.assertTrue(unknown.exists())

    def test_success_and_guarded_rollback(self):
        for fail,bridge,move_port in ((False,False,False),(True,False,False),(False,True,False),(True,True,False),(False,False,True),(True,False,True)):
            with self.subTest(fail=fail,bridge=bridge,move_port=move_port),tempfile.TemporaryDirectory() as tmp:
                path=Path(tmp)/'compose.yml'
                original=b'services:\n  phone:\n    image: old\n'
                if bridge:original+=b'    network_mode: host\n    environment:\n      ARC_AUTH_SOCKET: /run/arc-auth/auth.sock\n'
                if move_port:original+=b'    ports:\n      - "127.0.0.1:8889:8889"\n    environment:\n      ARC_AUTH_SOCKET: /run/arc-auth/auth.sock\n'
                path.write_bytes(original)
                old={'Id':'old-container','Image':'old-id','State':{'Running':True}}
                new={'Id':'new-container','Image':'new-id','State':{'Running':True}}
                if move_port:
                    old['NetworkSettings']={'Ports':{'8889/tcp':[{'HostIp':'127.0.0.1','HostPort':'8889'}]}}
                    new['NetworkSettings']={'Ports':{'8889/tcp':[{'HostIp':'127.0.0.1','HostPort':'8789'}]}}
                current=[old]
                calls=[]
                def replace(*args):
                    current[0]=new if b'image: new' in path.read_bytes() else old
                    calls.append(current[0]['Image'])
                def verify(service,image):
                    if fail and image=='new-id':raise d.Refused('failed health')
                with patch.object(d,'SERVICES',{'arc':('fixture','phone','fixture',path,0,'/mcp')}),patch.object(d,'BACKUPS',Path(tmp)/'backups'),patch.object(d.os,'geteuid',return_value=0),patch.object(d,'git',return_value=''),patch.object(d,'verify_release_inputs'),patch.object(d,'locked',side_effect=lambda _:nullcontext()),patch.object(d,'assess',return_value=('new','new-id',old,original.decode(),[])),patch.object(d,'inspect',side_effect=lambda *a:current[0]),patch.object(d,'safe_stop') as stop,patch.object(d,'save_logs'),patch.object(d,'backup_db'),patch.object(d,'compose',side_effect=replace),patch.object(d,'ready',side_effect=verify),patch.object(d,'check_arc_port_free') as check_port:
                    if fail:
                        with self.assertRaises(d.Refused):d.apply('arc','1234567','',bridge,move_port)
                        self.assertEqual(calls,['new-id','old-id'])
                        self.assertEqual(path.read_bytes(),original)
                        self.assertEqual(stop.call_count,2)
                    else:
                        d.apply('arc','1234567','',bridge,move_port)
                        self.assertEqual(calls,['new-id'])
                        self.assertIn(b'image: new',path.read_bytes())
                        if bridge:
                            self.assertIn(b'127.0.0.1:8889:8889',path.read_bytes())
                            self.assertNotIn(b'network_mode:',path.read_bytes())
                        self.assertEqual(stop.call_count,1)
                        if move_port:self.assertIn(b'127.0.0.1:8789:8889',path.read_bytes())
                    self.assertEqual(check_port.call_count,int(move_port))

if __name__=='__main__':unittest.main()
