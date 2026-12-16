import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

spec=importlib.util.spec_from_file_location("catalog",Path(__file__).with_name("backup-catalog.py"))
c=importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)

class CatalogTests(unittest.TestCase):
    def test_catalog_hashes_and_explanations(self):
        with tempfile.TemporaryDirectory() as d:
            r=Path(d);(r/c.META).write_text(json.dumps({"sample":{"original":"/previous/sample","purpose":"sample purpose","status":"history"}}))
            p=r/"sample";p.mkdir();(p/"relay.sqlite").write_bytes(b"example")
            (p/"dangling").symlink_to("/does-not-exist")
            result=c.generate(r)
            self.assertEqual(result["groups"],1);self.assertEqual(result["entries"],2)
            data=json.loads((r/c.INDEX).read_text());self.assertEqual(len(data["files"]),2)
            self.assertEqual(next(x for x in data["files"] if x["type"]=="file")["sha256"],c.hashlib.sha256(b"example").hexdigest())
            self.assertIn("/previous/sample",(r/c.DOCS/"sample.md").read_text())
            self.assertIn("BRC",(r/c.DOCS/"sample.md").read_text())
            self.assertEqual(c.generate(r)["entries"],2)
            (p/"relay.sqlite").write_bytes(b"changed")
            c.generate(r);data=json.loads((r/c.INDEX).read_text())
            self.assertEqual(next(x for x in data["files"] if x["type"]=="file")["sha256"],c.hashlib.sha256(b"changed").hexdigest())
    def test_removed_group_description_only(self):
        with tempfile.TemporaryDirectory() as d:
            r=Path(d);(r/c.META).write_text("{}")
            group=r/"removed";group.mkdir();(group/"sample.txt").write_text("test")
            c.generate(r)
            doc=r/c.DOCS/"removed.md";self.assertTrue(doc.is_file())
            manual=r/c.DOCS/"manual.md";manual.write_text("keep")
            (group/"sample.txt").unlink();group.rmdir()
            c.generate(r)
            self.assertFalse(doc.exists())
            self.assertEqual(manual.read_text(),"keep")
    def test_root_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            r=Path(d);r.chmod(0o755)
            with self.assertRaises(ValueError):c.generate(r)
    def test_specific_descriptions(self):
        self.assertIn("방화벽",c.describe(Path("live.v4")))
        self.assertIn("인증",c.describe(Path(".env")))
        self.assertIn("암호화",c.describe(Path("brc-encrypted-backup")))
if __name__=="__main__":unittest.main()
