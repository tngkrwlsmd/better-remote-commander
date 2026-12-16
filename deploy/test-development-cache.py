import importlib.util, os, tempfile, unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location("cache",Path(__file__).with_name("development-cache.py"))
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
class CacheTests(unittest.TestCase):
    def test_age_and_limit(self):
        n=100*c.DAY
        self.assertFalse(c.eligible(512*c.MIB,n-10,256,n))
        self.assertTrue(c.eligible(256*c.MIB,n-c.DAY,256,n))
        self.assertFalse(c.eligible(16*c.MIB,n-6*c.DAY,256,n))
        self.assertTrue(c.eligible(16*c.MIB,n-7*c.DAY,256,n))
        self.assertFalse(c.eligible(c.MIB,n-30*c.DAY,256,n))
    def test_link_root_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/"real").mkdir();(p/"link").symlink_to(p/"real")
            with self.assertRaises(ValueError):c.inventory(p/"link",os.geteuid())
    def test_hardlinks_and_symlinks(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);q=p/"cache";q.mkdir()
            (q/"a").write_bytes(b"x"*32768);os.link(q/"a",q/"b")
            (p/"outside").write_bytes(b"x"*1048576);(q/"link").symlink_to(p/"outside")
            self.assertLess(c.inventory(q,os.geteuid())[0],128*1024)
    def test_protected_paths(self):
        for path,_,_ in c.POLICY:
            for marker in ("node_modules","/tools","/versions","/store"):
                self.assertNotIn(marker,path)
if __name__=="__main__":unittest.main()
