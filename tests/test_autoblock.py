import contextlib
import io
import json
import pathlib
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from snorpy import denylist
from snorpy.correlate import Correlator, CorrelatorConfig


class CorrelatorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = pathlib.Path(self.tmp.name)
        self.honeypot_log = self.directory / "honeypot.jsonl"
        self.alerts_log = self.directory / "alerts.jsonl"
        self.honeypot_log.write_text("", encoding="utf-8")
        self.alerts_log.write_text("", encoding="utf-8")
        self.output = self.directory / "denylist.json"
        self.events = self.directory / "blocks.jsonl"
        quiet = contextlib.redirect_stderr(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def config(self, **overrides):
        values = {
            "honeypot_log": str(self.honeypot_log),
            "alerts_log": str(self.alerts_log),
            "output_path": str(self.output),
            "event_log": str(self.events),
            "ttl": 30,
            "max_entries": 10,
            "allowlist": (),
            "sources": ("honeypot", "alerts"),
            "block_on_honeypot_tag": False,
            "dry_run": False,
            "apply_enabled": False,
            "apply_interval": 5.0,
            "policy_path": "/etc/ravelin/policy.yaml",
        }
        values.update(overrides)
        return CorrelatorConfig(**values)

    def worker(self, **overrides):
        return Correlator(self.config(**overrides))

    def append(self, path, payload):
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload) + "\n")

    def event_lines(self):
        if not self.events.exists():
            return []
        return [json.loads(line) for line in
                self.events.read_text(encoding="utf-8").splitlines()]

    def test_tailing_skips_lines_present_at_startup(self):
        self.append(self.honeypot_log, {"event": "connect", "src_ip": "203.0.113.1"})
        worker = self.worker()
        worker.tail(str(self.honeypot_log), "honeypot", 1000.0)
        self.assertEqual(worker.entries, {})

    def test_private_loopback_linklocal_ula_and_invalid_ips_skipped(self):
        worker = self.worker()
        for src_ip in ("127.0.0.1", "10.0.0.1", "172.16.0.1",
                       "192.168.1.5", "169.254.1.1", "::1", "fc00::1",
                       "fe80::1", "not-an-ip", "1.2.3.4; rm -rf /"):
            self.assertFalse(worker.add(src_ip, "honeypot", now=1000.0))
        self.assertEqual(worker.entries, {})
        self.assertEqual(self.event_lines(), [])

    def test_allowlisted_address_is_skipped(self):
        worker = self.worker(allowlist=("198.51.100.0/24",))
        self.assertFalse(worker.add("198.51.100.9", "honeypot", now=1000.0))
        self.assertEqual(worker.entries, {})

    def test_vpn_endpoint_and_roaming_discovery_events_are_exempt(self):
        worker = self.worker(vpn_endpoints=("198.51.100.8/32",), roaming_seconds=30,
                             vpn_interfaces=("wg*",), trusted_interfaces=("wlan*",))
        self.assertFalse(worker.add("198.51.100.8", "alert", now=1))
        worker.process_line(json.dumps({"block": True, "src": "203.0.113.9",
                                        "proto": "tcp", "interface_transition": True,
                                        "iifname": "wlan0",
                                        "transition_age_seconds": 5}), "alerts", now=1)
        worker.process_line(json.dumps({"block": True, "src": "203.0.113.11",
                                        "proto": "tcp", "interface_transition": True,
                                        "iifname": "wg0", "transition_age_seconds": 5}),
                            "alerts", now=1)
        worker.process_line(json.dumps({"block": True, "src": "203.0.113.10",
                                        "proto": "udp", "dport": 5353,
                                        "dst": "224.0.0.251"}), "alerts", now=1)
        self.assertEqual(worker.entries, {})

    def test_duplicate_hit_refreshes_ttl_without_second_block_event(self):
        worker = self.worker()
        worker.add("203.0.113.9", "alert", now=1000.0)
        worker.add("203.0.113.9", "alert", now=1050.0)
        self.assertEqual(worker.entries["203.0.113.9"].expires, 1080.0)
        blocks = [event for event in self.event_lines() if event["event"] == "block"]
        self.assertEqual(len(blocks), 1)

    def test_max_entries_evicts_soonest_expiry(self):
        worker = self.worker(max_entries=2)
        for src_ip in ("203.0.113.9", "198.51.100.4", "2001:db8::9"):
            worker.add(src_ip, "honeypot", now=1000.0)
        self.assertEqual(len(worker.entries), 2)
        self.assertTrue(any(
            event.get("reason") == "max_entries"
            for event in self.event_lines()))

    def test_ttl_eviction_logs_unblock_and_clears_entry(self):
        worker = self.worker(ttl=2)
        worker.add("203.0.113.50", "honeypot", now=3000.0)
        worker.evict(3002.0)
        self.assertEqual(worker.entries, {})
        self.assertTrue(any(
            event.get("reason") == "ttl" for event in self.event_lines()))

    def test_dry_run_logs_events_without_writing_denylist(self):
        worker = self.worker(dry_run=True)
        worker.add("203.0.113.77", "honeypot", now=1000.0)
        worker.write_output()
        self.assertFalse(self.output.exists())
        self.assertTrue(any(event["event"] == "block"
                            for event in self.event_lines()))

    def test_output_is_versioned_and_sorted(self):
        worker = self.worker()
        worker.add("2001:db8::9", "honeypot", now=1000.0)
        worker.add("203.0.113.9", "honeypot", now=1000.0)
        worker.write_output(now=1000.0)
        doc = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual(doc["version"], 2)
        self.assertEqual([entry["ip"] for entry in doc["entries"]],
                         ["2001:db8::9", "203.0.113.9"])

    def test_existing_denylist_is_loaded_after_restart(self):
        first = self.worker()
        first.add("203.0.113.90", "honeypot", now=time.time())
        first.write_output()
        second = self.worker()
        self.assertIn("203.0.113.90", second.entries)

    def test_honeypot_connect_and_alert_block_are_correlated(self):
        worker = self.worker()
        worker.tail(str(self.honeypot_log), "honeypot", 1000.0)
        worker.tail(str(self.alerts_log), "alerts", 1000.0)
        self.append(self.honeypot_log, {"event": "connect", "src_ip": "203.0.113.5"})
        self.append(self.honeypot_log, {"event": "connect", "src_ip": "203.0.113.6"})
        self.append(self.alerts_log, {
            "event": "alert", "sid": 1000002, "src": "203.0.113.7",
            "block": True, "ttl_seconds": 60,
        })
        self.append(self.alerts_log, {
            "event": "alert", "sid": 1000001, "src": "203.0.113.8",
            "block": False,
        })
        worker.tail(str(self.honeypot_log), "honeypot", 1000.0)
        worker.tail(str(self.alerts_log), "alerts", 1000.0)
        self.assertIn("203.0.113.5", worker.entries)
        self.assertIn("203.0.113.6", worker.entries)
        self.assertIn("203.0.113.7", worker.entries)
        self.assertEqual(worker.entries["203.0.113.7"].expires, 1060.0)
        self.assertEqual(worker.entries["203.0.113.7"].reason, "sid:1000002")
        self.assertNotIn("203.0.113.8", worker.entries)

    def test_honeypot_tag_blocks_only_when_configured(self):
        payload = {"event": "alert", "sid": 9, "src": "203.0.113.11",
                   "honeypot_tag": "ssh-decoy", "ttl_seconds": 90}
        worker = self.worker()
        worker.process_line(json.dumps(payload), "alerts", 1000.0)
        self.assertEqual(worker.entries, {})
        tagged = self.worker(block_on_honeypot_tag=True)
        tagged.process_line(json.dumps(payload), "alerts", 1000.0)
        self.assertIn("203.0.113.11", tagged.entries)
        self.assertEqual(tagged.entries["203.0.113.11"].expires, 1090.0)

    def test_tail_holds_back_incomplete_line_until_newline(self):
        worker = self.worker()
        worker.tail(str(self.honeypot_log), "honeypot", 1000.0)
        with self.honeypot_log.open("a", encoding="utf-8") as handle:
            handle.write('{"event":"connect","src_ip":"203.0.113.25"')
        worker.tail(str(self.honeypot_log), "honeypot", 1000.0)
        self.assertEqual(worker.entries, {})
        with self.honeypot_log.open("a", encoding="utf-8") as handle:
            handle.write('}\n')
        worker.tail(str(self.honeypot_log), "honeypot", 1000.0)
        self.assertIn("203.0.113.25", worker.entries)

    def test_min_hits_requires_threshold_within_window_before_blocking(self):
        worker = self.worker(min_hits=3, hit_window_seconds=10)
        line = json.dumps({"event": "connect", "src_ip": "203.0.113.60"})
        worker.process_line(line, "honeypot", now=1000.0)
        worker.process_line(line, "honeypot", now=1004.0)
        self.assertNotIn("203.0.113.60", worker.entries)
        # First hit expires at 1011.0 (1011 - 1000 >= 10), leaving 2 hits.
        worker.process_line(line, "honeypot", now=1011.0)
        self.assertNotIn("203.0.113.60", worker.entries)
        # Third hit inside window triggers block.
        worker.process_line(line, "honeypot", now=1012.0)
        self.assertIn("203.0.113.60", worker.entries)

    def test_honeypot_requires_established_by_default(self):
        strict = self.worker(require_established=True)
        strict.process_line(
            json.dumps({
                "event": "connect", "proto": "tcp",
                "established": False, "src_ip": "203.0.113.61",
            }),
            "honeypot",
            now=1000.0,
        )
        self.assertNotIn("203.0.113.61", strict.entries)

        permissive = self.worker(require_established=False)
        permissive.process_line(
            json.dumps({
                "event": "connect", "proto": "tcp",
                "established": False, "src_ip": "203.0.113.61",
            }),
            "honeypot",
            now=1000.0,
        )
        self.assertIn("203.0.113.61", permissive.entries)

    def test_stateless_udp_alerts_require_udp_threshold_within_window(self):
        worker = self.worker(min_hits=1, udp_min_hits=3, udp_window_seconds=15)
        udp_alert = json.dumps({
            "event": "alert", "sid": 2001, "proto": "udp",
            "src": "203.0.113.62", "block": True, "ttl_seconds": 120,
        })
        worker.process_line(udp_alert, "alerts", now=2000.0)
        worker.process_line(udp_alert, "alerts", now=2005.0)
        self.assertNotIn("203.0.113.62", worker.entries)
        worker.process_line(udp_alert, "alerts", now=2010.0)
        self.assertIn("203.0.113.62", worker.entries)
        self.assertEqual(worker.entries["203.0.113.62"].expires, 2130.0)

    def test_unestablished_alert_skipped_when_require_established(self):
        worker = self.worker(require_established=True)
        worker.process_line(
            json.dumps({
                "event": "alert", "sid": 2002, "proto": "tcp",
                "established": False, "src": "203.0.113.63", "block": True,
            }),
            "alerts",
            now=1000.0,
        )
        self.assertNotIn("203.0.113.63", worker.entries)

    def test_write_failure_is_reported(self):
        worker = self.worker()
        worker.add("203.0.113.44", "honeypot", now=time.time())
        self.output.mkdir()
        self.assertFalse(worker.write_output())
        errors = [event for event in self.event_lines()
                  if event["event"] == "write_error"]
        self.assertEqual(len(errors), 1)


class DenylistTests(unittest.TestCase):
    def test_legacy_ip_list_is_migrated(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "denylist.json"
            path.write_text(json.dumps({"ips": ["203.0.113.7", "bad"]}),
                            encoding="utf-8")
            self.assertEqual(denylist.load_ips(str(path)), ["203.0.113.7"])

    def test_expired_entries_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "denylist.json"
            path.write_text(json.dumps({"version": 2, "entries": [
                {"ip": "203.0.113.7", "expires": 1000},
            ]}), encoding="utf-8")
            self.assertEqual(denylist.load_ips(str(path), now=2000), [])

    def test_entries_are_deduplicated(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "denylist.json"
            path.write_text(json.dumps({"version": 2, "entries": [
                {"ip": "203.0.113.7", "expires": 3000},
                {"ip": "203.0.113.7", "expires": 3000},
            ]}), encoding="utf-8")
            self.assertEqual(denylist.load_ips(str(path), now=2000),
                             ["203.0.113.7"])

    def test_limit_caps_the_ruleset_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "denylist.json"
            path.write_text(json.dumps({"version": 2, "entries": [
                {"ip": "203.0.113.7", "expires": 3000},
                {"ip": "203.0.113.8", "expires": 3000},
                {"ip": "203.0.113.9", "expires": 3000},
            ]}), encoding="utf-8")
            self.assertEqual(len(denylist.load_ips(str(path), now=2000,
                                                   limit=2)), 2)

    def test_write_entries_evicts_soonest_expiring_deterministically(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "denylist.json"
            entries = [
                denylist.BlockEntry("203.0.113.30", 2100.0, "honeypot"),
                denylist.BlockEntry("203.0.113.10", 2500.0, "honeypot"),
                denylist.BlockEntry("203.0.113.20", 2500.0, "honeypot"),
                denylist.BlockEntry("203.0.113.40", 2900.0, "honeypot"),
            ]
            kept = denylist.write_entries(
                str(path), entries, now=2000.0, max_entries=2)
            self.assertEqual(
                [item.ip for item in kept],
                ["203.0.113.20", "203.0.113.40"],
            )
            self.assertEqual(
                denylist.load_ips(str(path), now=2000.0, limit=2),
                ["203.0.113.20", "203.0.113.40"],
            )


if __name__ == "__main__":
    unittest.main()
