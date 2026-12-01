import importlib.util
import json
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_module(name, relative_path):
    path = ROOT / relative_path
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ab = load_module("autoblock_under_test", "python/autoblock.py")


class AutoblockTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        directory = pathlib.Path(self.tmp.name)
        self.log = directory / "honeypot.jsonl"
        self.log.write_text("", encoding="utf-8")
        self.out = directory / "denylist.json"
        self.events = directory / "autoblock.jsonl"

    def worker(self, ttl=30, max_entries=10, dry_run=False):
        return ab.Autoblock(str(self.log), str(self.out), ttl, max_entries,
                            str(self.events), dry_run)

    def append_connect(self, src_ip, event="connect"):
        with self.log.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"event": event, "src_ip": src_ip}) + "\n")

    def event_lines(self):
        if not self.events.exists():
            return []
        return [json.loads(line) for line in
                self.events.read_text(encoding="utf-8").splitlines()]

    def test_canonical_denylist_path(self):
        self.assertEqual(ab.DEFAULT_OUT, "/run/ravelin/denylist.json")

    def test_tailing_skips_lines_present_at_startup(self):
        self.append_connect("203.0.113.1")
        worker = self.worker()
        worker.read_new(1000.0)
        self.assertEqual(worker.entries, {})

    def test_private_loopback_linklocal_ula_and_invalid_ips_skipped(self):
        worker = self.worker()
        for src_ip in ("127.0.0.1", "10.0.0.1", "172.16.0.1",
                       "192.168.1.5", "169.254.1.1", "::1", "fc00::1",
                       "fe80::1", "not-an-ip", "1.2.3.4; rm -rf /"):
            worker.add(src_ip, 1000.0)
        self.assertEqual(worker.entries, {})
        self.assertEqual(self.event_lines(), [])

    def test_duplicate_hit_refreshes_ttl_without_second_block_event(self):
        worker = self.worker()
        worker.add("203.0.113.9", 1000.0)
        worker.add("203.0.113.9", 1050.0)
        self.assertEqual(worker.entries, {"203.0.113.9": 1080.0})
        blocks = [event for event in self.event_lines()
                  if event["event"] == "block"]
        self.assertEqual(len(blocks), 1)

    def test_max_entries_evicts_oldest_expiry(self):
        worker = self.worker(max_entries=2)
        for src_ip in ("203.0.113.9", "198.51.100.4", "2001:db8::9"):
            worker.add(src_ip, 1000.0)
        self.assertEqual(len(worker.entries), 2)
        self.assertTrue(any(
            event.get("reason") == "max_entries"
            for event in self.event_lines()))

    def test_ttl_eviction_logs_unblock_and_clears_entry(self):
        worker = self.worker(ttl=2)
        worker.add("203.0.113.50", 3000.0)
        worker.evict(3002.0)
        self.assertEqual(worker.entries, {})
        self.assertTrue(any(
            event.get("reason") == "ttl" for event in self.event_lines()))

    def test_dry_run_logs_events_without_writing_denylist(self):
        worker = self.worker(dry_run=True)
        self.append_connect("203.0.113.77")
        worker.read_new(1000.0)
        worker.write_output()
        self.assertFalse(self.out.exists())
        self.assertTrue(any(event["event"] == "block"
                            for event in self.event_lines()))

    def test_output_is_sorted_json(self):
        worker = self.worker()
        worker.add("2001:db8::9", 1000.0)
        worker.add("203.0.113.9", 1000.0)
        worker.write_output()
        doc = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(doc["ips"], ["2001:db8::9", "203.0.113.9"])

    def test_cli_rejects_nonpositive_ttl_and_max(self):
        self.assertEqual(ab.main(["--ttl", "0"]), 2)
        self.assertEqual(ab.main(["--max", "0"]), 2)

    def test_write_failure_is_reported_and_retried(self):
        worker = self.worker()
        worker.add("203.0.113.44", 1000.0)
        self.out.mkdir()
        self.assertFalse(worker.write_output())
        self.assertFalse(self.out.is_file())
        self.assertTrue(worker.dirty)
        errors = [event for event in self.event_lines()
                  if event["event"] == "write_error"]
        self.assertEqual(len(errors), 1)
        blocks = [event for event in self.event_lines()
                  if event["event"] == "block"]
        self.assertEqual(len(blocks), 1)
        self.out.rmdir()
        self.assertTrue(worker.write_output())
        self.assertFalse(worker.dirty)
        doc = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(doc["ips"], ["203.0.113.44"])
        blocks = [event for event in self.event_lines()
                  if event["event"] == "block"]
        self.assertEqual(len(blocks), 1)

    def test_run_retries_failed_denylist_write(self):
        worker = self.worker()
        worker.add("203.0.113.60", ab.time.time())
        self.out.mkdir()
        worker.last_write = 0.0
        original_sleep = ab.time.sleep
        sleeps = []

        def fake_sleep(seconds):
            sleeps.append(seconds)
            if len(sleeps) == 1:
                self.out.rmdir()
            if len(sleeps) >= 2:
                worker.stop = True

        ab.time.sleep = fake_sleep
        try:
            rc = worker.run()
        finally:
            ab.time.sleep = original_sleep
        self.assertEqual(rc, 0)
        doc = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(doc["ips"], ["203.0.113.60"])
        blocks = [event for event in self.event_lines()
                  if event["event"] == "block"]
        self.assertEqual(len(blocks), 1)
        self.assertTrue(any(event["event"] == "write_error"
                            for event in self.event_lines()))


if __name__ == "__main__":
    unittest.main()
