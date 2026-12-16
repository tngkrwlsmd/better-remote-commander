import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("retention", Path(__file__).with_name("storage-retention.py"))
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)

def image(n):
    return "sha256:" + format(n, "064x")

class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.now = 100000
        self.records = {
            "brc": (Path("brc-backup"), {"old": image(1), "new": image(2), "verifiedAt": int((self.now - 600) * 1e9)}),
            "arc": (Path("arc-backup"), {"old": image(3), "new": image(4), "verifiedAt": int((self.now - 600) * 1e9)}),
        }
        self.running = {"brc": ("b", image(2)), "arc": ("a", image(4))}
        self.mapping = {
            "brc-relay-local:previous": image(1), "brc-relay-local:current": image(2),
            "arc-relay-local:previous": image(3), "arc-relay-local:current": image(4),
            "brc-relay-local:old": image(5), "arc-relay-local:old": image(6),
        }
        self.used = {image(2), image(4)}
        self.created = {v: self.now - 1000 for v in self.mapping.values()}

    def test_current_and_immediate_rollback_survive(self):
        self.assertEqual(r.choose(self.mapping, self.used, self.running, self.records),
                         ["arc-relay-local:old", "brc-relay-local:old"])

    def test_stopped_containers_are_protected(self):
        self.assertEqual(r.choose(self.mapping, self.used | {image(5)}, self.running, self.records),
                         ["arc-relay-local:old"])

    def test_missing_previous_fails_closed(self):
        del self.mapping["brc-relay-local:previous"]
        with self.assertRaises(r.Refused):
            r.choose(self.mapping, self.used, self.running, self.records)

    def test_unrecorded_live_fails_closed(self):
        self.running["brc"] = ("b", image(7))
        with self.assertRaises(r.Refused):
            r.choose(self.mapping, self.used, self.running, self.records)

    def test_newest_staged_candidate_per_service_only(self):
        self.mapping["brc-relay-local:staged-older"] = image(7)
        self.mapping["brc-relay-local:staged-newest"] = image(8)
        self.mapping["arc-relay-local:staged"] = image(9)
        self.created.update({image(7): self.now-200, image(8): self.now-100, image(9): self.now-300})
        staged = r.pending(self.mapping, self.created, self.records, self.now)
        self.assertEqual(staged, {image(8), image(9)})
        drops = r.choose(self.mapping, self.used | staged, self.running, self.records)
        self.assertIn("brc-relay-local:staged-older", drops)
        self.assertNotIn("brc-relay-local:staged-newest", drops)

    def test_staged_expiry(self):
        self.mapping["brc-relay-local:staged"] = image(7)
        self.created[image(7)] = self.now-100
        self.assertEqual(r.pending(self.mapping, self.created, self.records, self.now+6*3600), set())

if __name__ == "__main__":
    unittest.main()
