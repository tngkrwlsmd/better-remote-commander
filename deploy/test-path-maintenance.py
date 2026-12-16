import importlib.util,json,os,tempfile,time,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location("cache",Path(__file__).with_name("development-cache.py"))
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
class PathTests(unittest.TestCase):
    def test_missing_target_and_external_link(self):
        with tempfile.TemporaryDirectory() as d:
            home=Path(d);p=home/("a"*32)
            p.symlink_to(home/"gone")
            self.assertTrue(c.stale_project_link(p,home,os.getuid(),time.time()+2*c.DAY))
            (home/"gone").mkdir()
            self.assertFalse(c.stale_project_link(p,home,os.getuid(),time.time()+2*c.DAY))
            p.unlink();p.symlink_to("/not-our-project")
            self.assertFalse(c.stale_project_link(p,home,os.getuid(),time.time()+2*c.DAY))
    def test_unmarked_never_deleted(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            self.assertEqual(c.disposable_workspace(p,os.getuid(),time.time()+2*c.DAY,"test"),(False,"unmarked"))
    def test_marked_orphan_and_live(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);marker=p/".brc-workspace.json"
            row={"schema":1,"purpose":"test","pid":os.getpid(),
                 "start_ticks":Path("/proc/self/stat").read_text().rsplit(")",1)[1].split()[19],
                 "boot_id":Path("/proc/sys/kernel/random/boot_id").read_text().strip(),"created":int(time.time())}
            marker.write_text(json.dumps(row));marker.chmod(0o600)
            self.assertEqual(c.disposable_workspace(p,os.getuid(),time.time()+2*c.DAY,"test"),(False,"live workspace"))
            row["boot_id"]="old-boot";marker.write_text(json.dumps(row))
            self.assertFalse(c.disposable_workspace(p,os.getuid(),time.time(),"test")[0])
            self.assertTrue(c.disposable_workspace(p,os.getuid(),time.time()+2*c.DAY,"test")[0])
    def test_marker_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/".brc-workspace.json").symlink_to("/etc/passwd")
            self.assertFalse(c.disposable_workspace(p,os.getuid(),time.time()+2*c.DAY,"test")[0])
    def test_maintenance_applies_only_to_verified_orphans(self):
        import shutil
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            home=Path(d);tmp=home/"tmp";tmp.mkdir()
            stale=tmp/"brc-test-run-stale";stale.mkdir(mode=0o700)
            unmarked=tmp/"brc-test-run-unmarked";unmarked.mkdir(mode=0o700)
            (stale/"result").write_text("fixture")
            marker=stale/".brc-workspace.json"
            marker.write_text(json.dumps({"schema":1,"purpose":"test","pid":123,
                "start_ticks":"1","boot_id":"old-boot","created":int(time.time())}))
            marker.chmod(0o600)
            registry=home/".local/share/pnpm/store/v11/projects";registry.mkdir(parents=True)
            missing=registry/("a"*32);missing.symlink_to(home/"gone")
            present=registry/("b"*32);present.symlink_to(unmarked)
            def execute(args,timeout):
                p=Path(args[-1])
                self.assertTrue(p.is_relative_to(home))
                if p.is_symlink():p.unlink()
                else:shutil.rmtree(p)
            with patch.object(c,"busy",return_value=False):
                result=c.maintain_paths(home,os.getuid(),home/"repo",time.time()+2*c.DAY,True,execute,tmp)
            self.assertEqual(result["removed_roots"],1)
            self.assertEqual(result["removed_project_links"],1)
            self.assertFalse(stale.exists());self.assertTrue(unmarked.is_dir())
            self.assertFalse(missing.is_symlink());self.assertTrue(present.is_symlink())
if __name__=="__main__":unittest.main()
