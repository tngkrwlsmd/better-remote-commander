import importlib.util
import pathlib
import sqlite3
import tempfile
import unittest
import time
import os
P=pathlib.Path
spec=importlib.util.spec_from_file_location('observer',P(__file__).with_name('operation-observer.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class ObserverTest(unittest.TestCase):
    def test_metadata_and_failure(self):
        with tempfile.TemporaryDirectory() as t:
            root=P(t);db=root/'test.sqlite';group=root/'cgroup';group.mkdir();proc=root/'proc';proc.mkdir();(proc/'1').mkdir();(proc/'1'/'exe').symlink_to('/usr/bin/systemctl')
            (group/'cgroup.procs').write_text('1\n')
            now=int(time.time())
            with sqlite3.connect(db) as con:
                con.execute('CREATE TABLE operation_risk(id INTEGER, ts INTEGER, level INTEGER, outcome INTEGER)')
                con.execute('INSERT INTO operation_risk VALUES(1,?,4,1)',(now*1000,))
            result=m.sample(db,group,proc,now)
            self.assertTrue(result['complete']);self.assertEqual(result['high_24h'],1);self.assertEqual(result['process_sample'],{'service':1})
            with sqlite3.connect(db) as con:con.execute('DROP TABLE operation_risk')
            with self.assertRaises(sqlite3.Error):m.sample(db,group,proc,now)
    def test_kernel_metadata_and_publish(self):
        with tempfile.TemporaryDirectory() as t:
            root=P(t);state=root/'kernel.json';now=int(time.time())
            import json
            counts={x:1 for x in ('exec','open','read','write','unlink','rename')}
            data={'time':now,'started':now-10,'complete':True,'counts':counts}
            state.write_text(json.dumps(data));self.assertEqual(m.kernel_snapshot(state,now),data)
            self.assertIsNone(m.kernel_snapshot(state,now+46))
            data['counts']['read']=-1;state.write_text(json.dumps(data));self.assertIsNone(m.kernel_snapshot(state,now))
            if os.getuid()==0:
                dest=root/'status.json';m.publish(dest,{'complete':True});self.assertEqual(json.loads(dest.read_text()),{'complete':True})
                self.assertEqual(dest.stat().st_mode&0o777,0o644)
    def test_event_counter_parser(self):
        spec=importlib.util.spec_from_file_location('events',P(__file__).with_name('operation-events.py'))
        e=importlib.util.module_from_spec(spec);spec.loader.exec_module(e)
        event='sched:sched_process_exec';self.assertEqual(e.parse('10.0,5,,'+event+','+e.GROUP+',100,100.00,,'),(10.0,event,5))
        with self.assertRaises(ValueError):e.parse('10.0,<not counted>,,'+event+','+e.GROUP+',100,0.00,,')
        with self.assertRaises(ValueError):e.parse('10.0,5,,'+event+','+e.GROUP+',100,50.00,,')
if __name__=='__main__':unittest.main()
