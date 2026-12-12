import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from snorpy import cli, nft
from snorpy.errors import ValidationError
from snorpy.sync import ApplyOptions, apply, build_target, diff, report_validation_error

FAKE_NFT = """\
#!/usr/bin/env python3
import json
import os
import sys

STATE = {state!r}
LOG = {log!r}

def load():
    try:
        with open(STATE, encoding="utf-8") as handle:
            return json.load(handle)
    except OSError:
        return None

def apply_commands(commands):
    with open(LOG, "a", encoding="utf-8") as log_handle:
        log_handle.write(json.dumps(commands) + "\\n")
    doc = load() or {{"nftables": []}}
    entries = list(doc.get("nftables", []))
    for command in commands:
        if "delete" in command:
            delete = command["delete"]
            if "table" in delete:
                entries = []
            elif "element" in delete:
                info = delete["element"]
                name = info.get("name")
                to_del = set(info.get("elem") or [])
                for item in entries:
                    named = item.get("set")
                    if isinstance(named, dict) and named.get("name") == name:
                        existing = list(named.get("elem") or [])
                        named["elem"] = [e for e in existing if e not in to_del]
            continue
        add = command.get("add")
        if not isinstance(add, dict):
            continue
        if "element" in add:
            info = add["element"]
            name = info.get("name")
            to_add = list(info.get("elem") or [])
            for item in entries:
                named = item.get("set")
                if isinstance(named, dict) and named.get("name") == name:
                    existing = list(named.get("elem") or [])
                    for elem in to_add:
                        if elem not in existing:
                            existing.append(elem)
                    named["elem"] = existing
            continue
        for key, value in add.items():
            if isinstance(value, dict):
                value = dict(value)
                value["handle"] = len(entries) + 1
                value["packets"] = 9
                value["bytes"] = 900
            entries.append({{key: value}})
    with open(STATE, "w", encoding="utf-8") as handle:
        json.dump({{"nftables": entries}}, handle)

args = sys.argv[1:]
if args[:2] == ["-j", "list"]:
    document = load()
    if document is None:
        sys.stderr.write("No such file or directory\\n")
        sys.exit(1)
    json.dump(document, sys.stdout)
    sys.exit(0)
if args == ["-j", "-f", "-"]:
    payload = json.load(sys.stdin)
    apply_commands(payload.get("nftables", []))
    sys.exit(0)
sys.stderr.write("unexpected arguments: %s\\n" % " ".join(args))
sys.exit(2)
"""

POLICY = """\
version: 2
default_policy: drop
allow:
  inbound_tcp: [22]
engine:
  enabled: false
honeypot:
  enabled: false
autoblock:
  enabled: false
paths:
  runtime_dir: {dir}/run
  rules: {dir}/run/rules.json
  runtime: {dir}/run/runtime.json
  denylist: {dir}/run/denylist.json
  fingerprint: {dir}/run/fingerprint
  lock: {dir}/run/lock
  alerts: {dir}/log/alerts.jsonl
  honeypot: {dir}/log/honeypot.jsonl
  blocks: {dir}/log/blocks.jsonl
"""


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = pathlib.Path(self.tmp.name)
        self.policy = self.directory / "policy.yaml"
        self.state = self.directory / "state.json"
        self.batch_log = self.directory / "batches.jsonl"
        self.write_policy()
        self.nft = self.directory / "nft"
        self.nft.write_text(
            FAKE_NFT.format(state=str(self.state), log=str(self.batch_log)),
            encoding="utf-8")
        self.nft.chmod(0o755)

    def write_policy(self, tcp="[22]", autoblock=False, rules=None):
        text = POLICY.format(dir=self.directory)
        text = text.replace("inbound_tcp: [22]", f"inbound_tcp: {tcp}")
        if autoblock:
            text = text.replace(
                "autoblock:\n  enabled: false",
                "autoblock:\n  enabled: true",
            )
        if rules is not None:
            text += f"rules: {json.dumps(rules)}\n"
        self.policy.write_text(text, encoding="utf-8")

    def batches(self):
        if not self.batch_log.exists():
            return []
        return [
            json.loads(line)
            for line in self.batch_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def options(self, **overrides):
        values = {
            "policy_path": str(self.policy),
            "nft_path": str(self.nft),
        }
        values.update(overrides)
        return ApplyOptions(**values)

    def test_first_apply_installs_and_second_is_skipped(self):
        first = apply(self.options())
        self.assertEqual(first["status"], "ok")
        self.assertEqual(first["reason"], "table_missing")
        self.assertTrue(self.state.exists())
        second = apply(self.options())
        self.assertEqual(second["status"], "skipped")
        self.assertEqual(second["reason"], "unchanged")

    def test_fingerprint_is_stable_and_changes_with_policy(self):
        options = self.options()
        first = build_target(options).fingerprint
        self.assertEqual(first, build_target(options).fingerprint)
        self.write_policy(tcp="[22, 443]")
        self.assertNotEqual(first, build_target(options).fingerprint)

    def test_validate_only_never_touches_kernel(self):
        report = apply(self.options(validate_only=True))
        self.assertEqual(report["event"], "validate")
        self.assertFalse(self.state.exists())

    def test_dry_run_never_touches_kernel(self):
        report = apply(self.options(dry_run=True))
        self.assertEqual(report["status"], "dry_run")
        self.assertFalse(self.state.exists())
        self.assertIn("nftables", report["ruleset"])

    def test_metadata_is_restored_when_kernel_matches(self):
        apply(self.options())
        rules = self.directory / "run/rules.json"
        rules.unlink()
        second = apply(self.options())
        self.assertEqual(second["status"], "skipped")
        self.assertEqual(second["reason"], "outputs_restored")
        self.assertTrue(rules.exists())

    def test_invalid_policy_installs_panic_table_when_missing(self):
        self.write_policy(tcp="[70000]")
        options = self.options()
        with self.assertRaises(ValidationError):
            build_target(options)
        out = io.StringIO()
        with contextlib.redirect_stderr(out):
            code = report_validation_error(ValidationError("bad"), options)
        self.assertEqual(code, 1)
        document = json.loads(self.state.read_text(encoding="utf-8"))
        names = [item["chain"]["name"] for item in document["nftables"]
                 if "chain" in item]
        self.assertEqual(sorted(names), ["forward", "input", "inspect", "output"])
        self.assertNotIn("queue", json.dumps(document))

    def test_invalid_policy_leaves_existing_table_untouched(self):
        apply(self.options())
        before = self.state.read_bytes()
        options = self.options()
        out = io.StringIO()
        with contextlib.redirect_stderr(out):
            report_validation_error(ValidationError("bad"), options)
        self.assertEqual(before, self.state.read_bytes())

    def test_kernel_drift_triggers_reapply(self):
        apply(self.options())
        drift = self.directory / "drift.json"
        drift.write_text(json.dumps({"nftables": [
            {"chain": {"family": "inet", "table": "ravelin",
                       "name": "input", "policy": "accept"}},
        ]}), encoding="utf-8")
        self.state.write_bytes(drift.read_bytes())
        report = apply(self.options())
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["reason"], "kernel_drift")

    def test_denylist_changes_use_incremental_set_updates(self):
        self.write_policy(autoblock=True)
        first = apply(self.options())
        self.assertEqual(first["status"], "ok")
        self.assertEqual(first["reason"], "table_missing")

        denylist_path = self.directory / "run/denylist.json"
        denylist_path.write_text(json.dumps({
            "version": 2,
            "entries": [
                {"ip": "203.0.113.10", "expires": 4000000000},
                {"ip": "2001:db8::10", "expires": 4000000000},
            ],
        }), encoding="utf-8")
        second = apply(self.options())
        self.assertEqual(second["status"], "ok")
        self.assertEqual(second["reason"], "denylist_set_sync")
        last_batch = self.batches()[-1]
        self.assertFalse(any("delete" in cmd and "table" in cmd["delete"] for cmd in last_batch))
        self.assertTrue(any("add" in cmd and "element" in cmd["add"] for cmd in last_batch))

        # Remove one IP and add another incrementally.
        denylist_path.write_text(json.dumps({
            "version": 2,
            "entries": [
                {"ip": "203.0.113.11", "expires": 4000000000},
                {"ip": "2001:db8::10", "expires": 4000000000},
            ],
        }), encoding="utf-8")
        third = apply(self.options())
        self.assertEqual(third["status"], "ok")
        self.assertEqual(third["reason"], "denylist_set_sync")
        last_batch = self.batches()[-1]
        self.assertTrue(any("delete" in cmd and "element" in cmd["delete"] for cmd in last_batch))
        self.assertTrue(any("add" in cmd and "element" in cmd["add"] for cmd in last_batch))

        # Policy change falls back to full atomic replacement.
        self.write_policy(tcp="[22, 443]", autoblock=True)
        fourth = apply(self.options())
        self.assertEqual(fourth["status"], "ok")
        self.assertEqual(fourth["reason"], "kernel_drift")
        last_batch = self.batches()[-1]
        self.assertTrue(any("delete" in cmd and "table" in cmd["delete"] for cmd in last_batch))

    def test_diff_previews_changes_without_mutating_kernel_or_files(self):
        before = diff(self.options())
        self.assertEqual(before["apply_mode"], "full_replace")
        self.assertEqual(before["kernel_table"], "missing")
        self.assertTrue(before["has_changes"])
        self.assertFalse(self.state.exists())

        apply(self.options())
        unchanged = diff(self.options())
        self.assertEqual(unchanged["apply_mode"], "none")
        self.assertFalse(unchanged["has_changes"])

        self.write_policy(autoblock=True, rules=[{"sid": 5001, "action": "alert"}])
        apply(self.options())
        denylist_path = self.directory / "run/denylist.json"
        denylist_path.write_text(json.dumps({
            "version": 2,
            "entries": [{"ip": "203.0.113.55", "expires": 4000000000}],
        }), encoding="utf-8")
        set_diff = diff(self.options())
        self.assertEqual(set_diff["apply_mode"], "incremental_set")
        self.assertEqual(set_diff["denylist_sets"]["denylist_v4"]["add"], ["203.0.113.55"])

        self.write_policy(tcp="[22, 443]", autoblock=True, rules=[
            {"sid": 5001, "action": "drop"},
            {"sid": 5002, "action": "alert"},
        ])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["diff", "--policy", str(self.policy), "--nft", str(self.nft)])
        self.assertEqual(rc, 0)
        cli_report = json.loads(out.getvalue())
        self.assertEqual(cli_report["apply_mode"], "full_replace")
        self.assertEqual(cli_report["compiled_rules"]["added_sids"], [5002])
        self.assertEqual(cli_report["compiled_rules"]["modified_sids"], [5001])


class PanicRulesetTests(unittest.TestCase):
    def test_panic_ruleset_accepts_loopback_and_established(self):
        text = json.dumps(nft.panic_ruleset())
        self.assertIn('"state"', text)
        self.assertIn('"lo"', text)
        self.assertNotIn('"queue"', text)


if __name__ == "__main__":
    unittest.main()
