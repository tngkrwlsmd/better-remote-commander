import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("compact", Path(__file__).with_name("release-compaction.py"))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)

class CompactTests(unittest.TestCase):
    def test_exact_duplicates_only(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            body = b"x" * 32768
            for name, data in (("a", body), ("b", body), ("different", b"y" * len(body)), ("executable", body)):
                (root / name).write_bytes(data)
            (root / "executable").chmod(0o755)
            (root / "link").symlink_to("a")
            self.assertEqual(c.compact_package(root)["files"], 1)
            self.assertFalse(os.path.samefile(root/"a",root/"b"))
            self.assertEqual(c.compact_package(root, True)["files"], 1)
            self.assertTrue(os.path.samefile(root/"a",root/"b"))
            self.assertFalse(os.path.samefile(root/"a",root/"different"))
            self.assertFalse(os.path.samefile(root/"a",root/"executable"))
            self.assertTrue((root/"link").is_symlink())
            self.assertEqual(c.compact_package(root, True)["files"], 0)
    def test_external_hardlink_and_xattr_not_replaced(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            root = base/"pkg"
            root.mkdir()
            (root/"a").write_bytes(b"a"*32768)
            (root/"b").write_bytes(b"a"*32768)
            os.link(root/"b",base/"outside")
            (root/"c").write_bytes(b"a"*32768)
            os.setxattr(root/"c","user.test",b"value")
            self.assertEqual(c.compact_package(root, True)["files"], 0)
            self.assertTrue(os.path.samefile(root/"b",base/"outside"))
    def test_cross_release_only_same_runtime_paths(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);a=base/"a";b=base/"b"
            for p in (a,b):
                (p/"runtime").mkdir(parents=True)
                (p/"node_modules").mkdir()
                (p/"dist").mkdir()
                (p/"runtime/node").write_bytes(b"x"*32768)
                (p/"node_modules/diff").write_bytes((b"a" if p==a else b"b")*32768)
                (p/"dist/cli").write_bytes(b"z"*32768)
            original=(a/"runtime/node").stat().st_ino
            self.assertEqual(c.compact_releases(a,b,True)["files"],1)
            self.assertEqual((a/"runtime/node").stat().st_ino,original)
            self.assertTrue(os.path.samefile(a/"runtime/node",b/"runtime/node"))
            self.assertFalse(os.path.samefile(a/"dist/cli",b/"dist/cli"))
            self.assertFalse(os.path.samefile(a/"node_modules/diff",b/"node_modules/diff"))
            self.assertEqual(c.compact_releases(a,b,True)["files"],0)
    def test_writable_tree_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"bad"
            p.write_bytes(b"a"*32768)
            p.chmod(0o666)
            with self.assertRaises(ValueError):
                c.compact_package(Path(d),True)

if __name__ == "__main__":
    unittest.main()
