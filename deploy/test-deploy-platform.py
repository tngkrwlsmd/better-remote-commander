import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from contextlib import nullcontext

spec=importlib.util.spec_from_file_location('platform_deploy',Path(__file__).with_name('deploy-platform.py'))
d=importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)

class Deployment(unittest.TestCase):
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

    def test_image_update_preserves_config(self):
        self.assertEqual(d.replace_image('services:\n  relay:\n    image: old\n    stop_grace_period: 60s\n','new'),
                         'services:\n  relay:\n    image: new\n    stop_grace_period: 60s\n')
        with self.assertRaises(d.Refused):d.replace_image('services:\n','new')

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

    def test_success_and_guarded_rollback(self):
        for fail in (False,True):
            with self.subTest(fail=fail),tempfile.TemporaryDirectory() as tmp:
                path=Path(tmp)/'compose.yml'
                original=b'services:\n  phone:\n    image: old\n'
                path.write_bytes(original)
                old={'Id':'old-container','Image':'old-id','State':{'Running':True}}
                new={'Id':'new-container','Image':'new-id','State':{'Running':True}}
                current=[old]
                calls=[]
                def replace(*args):
                    current[0]=new if b'image: new' in path.read_bytes() else old
                    calls.append(current[0]['Image'])
                def verify(service,image):
                    if fail and image=='new-id':raise d.Refused('failed health')
                with patch.object(d,'SERVICES',{'arc':('fixture','phone','fixture',path,0,'/mcp')}),patch.object(d,'BACKUPS',Path(tmp)/'backups'),patch.object(d.os,'geteuid',return_value=0),patch.object(d,'git',return_value=''),patch.object(d,'locked',side_effect=lambda _:nullcontext()),patch.object(d,'assess',return_value=('new','new-id',old,original.decode(),[])),patch.object(d,'inspect',side_effect=lambda *a:current[0]),patch.object(d,'safe_stop') as stop,patch.object(d,'save_logs'),patch.object(d,'backup_db'),patch.object(d,'compose',side_effect=replace),patch.object(d,'ready',side_effect=verify):
                    if fail:
                        with self.assertRaises(d.Refused):d.apply('arc','1234567','')
                        self.assertEqual(calls,['new-id','old-id'])
                        self.assertEqual(path.read_bytes(),original)
                        self.assertEqual(stop.call_count,2)
                    else:
                        d.apply('arc','1234567','')
                        self.assertEqual(calls,['new-id'])
                        self.assertIn(b'image: new',path.read_bytes())
                        self.assertEqual(stop.call_count,1)

if __name__=='__main__':unittest.main()
