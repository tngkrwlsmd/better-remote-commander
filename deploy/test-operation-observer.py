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
if __name__=='__main__':unittest.main()
