import asyncio
import contextlib
import io
import json
import os
import pathlib
import socket
import struct
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from snorpy import cli, denylist, listeners, nft, preflight
from snorpy.correlate import Correlator, CorrelatorConfig
from snorpy.errors import NftError, ValidationError
from snorpy.honeypot import Honeypot, resolve_banner
from snorpy.schema import MAX_BANNER_BYTES, load_policy, validate_policy_doc
from snorpy.sync import (
    ApplyOptions,
    apply,
    build_target,
    confirm_apply,
    preflight as sync_preflight,
    rollback_apply,
)
from test_sync import FAKE_NFT


def base_server_doc():
    return {
        "version": 2,
        "profile": "server-edge",
        "default_policy": "drop",
        "admin_allow_cidrs": ["198.51.100.0/24", "2001:db8:ad::/48"],
        "protected_ports": {"tcp": [22], "udp": []},
        "allow": {
            "inbound_tcp": [22, 80, 443],
            "inbound_udp": [],
            "icmp": True,
            "dhcpv6": True,
        },
        "inline_drop": [],
        "reload": {
            "safe_apply": True,
            "confirm_timeout_seconds": 60,
            "preserve_active_ssh": True,
        },
        "engine": {"enabled": True, "queue_num": 100, "queue_bypass": True},
        "honeypot": {
            "enabled": True,
            "role": "edge",
            "ports": [2222],
            "collision_policy": "skip",
        },
        "autoblock": {"enabled": True, "max_entries": 5000},
    }


class ServerProfileAndGuardTests(unittest.TestCase):
    def test_bundled_server_presets_are_valid_and_default_deny(self):
        for name in (
            "edge-web.yaml",
            "app-node.yaml",
            "bastion.yaml",
        ):
            preset_path = ROOT / "profiles" / name
            policy = load_policy(str(preset_path))
            self.assertEqual(policy.default_policy, "drop")
            self.assertTrue(policy.engine.queue_bypass)
            self.assertIn(22, policy.protected_ports.tcp)
            self.assertIn(22, policy.allow_inbound_tcp)
            self.assertTrue(policy.reload.safe_apply)
            ruleset = nft.build_ruleset(policy)
            state = nft.target_state(ruleset)
            chains = {c["name"]: c["policy"] for c in state["chains"]}
            self.assertEqual(chains["input"], "drop")
            self.assertEqual(chains["forward"], "drop")
            self.assertEqual(chains["inspect"], "accept")

    def test_server_profile_requires_protected_ports(self):
        doc = base_server_doc()
        doc["protected_ports"] = {"tcp": [], "udp": []}
        with self.assertRaises(ValidationError):
            validate_policy_doc(doc)

    def test_protected_port_must_be_allowed(self):
        doc = base_server_doc()
        doc["allow"]["inbound_tcp"] = [80, 443]
        with self.assertRaises(ValidationError):
            validate_policy_doc(doc)

        doc2 = base_server_doc()
        doc2["protected_ports"] = {"tcp": [22], "udp": [51820]}
        with self.assertRaises(ValidationError):
            validate_policy_doc(doc2)

    def test_protected_ports_shorthand_list_accepted(self):
        doc = base_server_doc()
        doc["protected_ports"] = [22]
        policy = validate_policy_doc(doc)
        self.assertEqual(policy.protected_ports.tcp, (22,))
        self.assertEqual(policy.protected_ports.udp, ())

    def test_inline_drop_cannot_overlap_admin_allow_cidrs(self):
        doc = base_server_doc()
        doc["inline_drop"] = ["198.51.100.10/32"]
        with self.assertRaises(ValidationError):
            validate_policy_doc(doc)

    def test_honeypot_ports_cannot_overlap_protected_or_allowed_ports(self):
        doc = base_server_doc()
        doc["honeypot"]["ports"] = [22]
        with self.assertRaises(ValidationError):
            validate_policy_doc(doc)

        doc2 = base_server_doc()
        doc2["honeypot"]["ports"] = [80]
        with self.assertRaises(ValidationError):
            validate_policy_doc(doc2)

    def test_rules_cannot_drop_admin_cidrs_or_protected_ports(self):
        doc = base_server_doc()
        doc["rules"] = [{
            "sid": 9001,
            "action": "drop",
            "proto": "tcp",
            "src": "198.51.100.5",
            "dport": 80,
        }]
        with self.assertRaises(ValidationError):
            validate_policy_doc(doc)

        doc2 = base_server_doc()
        doc2["rules"] = [{
            "sid": 9002,
            "action": "block",
            "proto": "tcp",
            "dport": 22,
        }]
        with self.assertRaises(ValidationError):
            validate_policy_doc(doc2)

        doc3 = base_server_doc()
        doc3["rules"] = [{
            "sid": 9003,
            "action": "drop",
            "proto": "any",
        }]
        with self.assertRaises(ValidationError):
            validate_policy_doc(doc3)

        # Alert on protected port and DPI drop on non-protected port are valid.
        doc4 = base_server_doc()
        doc4["rules"] = [
            {"sid": 9004, "action": "alert", "proto": "tcp", "dport": 22},
            {"sid": 9005, "action": "drop", "proto": "tcp", "dport": 80, "payload": "evil"},
        ]
        parsed = validate_policy_doc(doc4)
        self.assertEqual(len(parsed.rules), 2)

    def test_nft_places_admin_protected_accept_before_queue_and_denylist(self):
        policy = validate_policy_doc(base_server_doc())
        ruleset = nft.build_ruleset(policy, denylist=["203.0.113.10"])
        commands = ruleset["nftables"]

        inspect_rules = [
            cmd["add"]["rule"]["expr"]
            for cmd in commands
            if cmd.get("add", {}).get("rule", {}).get("chain") == "inspect"
        ]
        self.assertEqual(len(inspect_rules), 3)
        self.assertIn("accept", inspect_rules[0][-1])
        self.assertIn("accept", inspect_rules[1][-1])
        self.assertIn("queue", inspect_rules[2][0])

        input_rules = [
            cmd["add"]["rule"]["expr"]
            for cmd in commands
            if cmd.get("add", {}).get("rule", {}).get("chain") == "input"
        ]
        # First two rules in input must accept admin_allow_cidrs -> protected_ports
        # before denylist_v4/denylist_v6 drops.
        self.assertIn("accept", input_rules[0][-1])
        self.assertIn("accept", input_rules[1][-1])
        deny_idx = next(
            i for i, expr in enumerate(input_rules)
            if any(item.get("match", {}).get("right") == "@denylist_v4" for item in expr)
        )
        self.assertLess(0, deny_idx)
        self.assertLess(1, deny_idx)

    def test_panic_ruleset_with_protected_ports(self):
        ruleset = nft.panic_ruleset(
            protected_tcp=[22],
            admin_allow_cidrs=["198.51.100.0/24"],
        )
        encoded = json.dumps(ruleset)
        self.assertIn('"policy": "drop"', encoded)
        self.assertIn("198.51.100.0", encoded)
        self.assertNotIn('"queue"', encoded)


class SafeApplyAndRollbackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = pathlib.Path(self.tmp.name)
        self.policy = self.dir / "policy.yaml"
        self.state = self.dir / "state.json"
        self.batch_log = self.dir / "batches.jsonl"
        self.nft = self.dir / "nft"
        self.nft.write_text(
            FAKE_NFT.format(state=str(self.state), log=str(self.batch_log)),
            encoding="utf-8",
        )
        self.nft.chmod(0o755)
        self.write_policy(tcp=[22, 80])

    def write_policy(self, tcp, admin_cidrs=None, inline_drop=None):
        doc = base_server_doc()
        doc["engine"]["enabled"] = False
        doc["honeypot"]["enabled"] = False
        doc["allow"]["inbound_tcp"] = tcp
        if admin_cidrs is not None:
            doc["admin_allow_cidrs"] = admin_cidrs
        if inline_drop is not None:
            doc["inline_drop"] = inline_drop
        doc["paths"] = {
            "runtime_dir": str(self.dir / "run"),
            "rules": str(self.dir / "run/rules.json"),
            "runtime": str(self.dir / "run/runtime.json"),
            "denylist": str(self.dir / "run/denylist.json"),
            "fingerprint": str(self.dir / "run/fingerprint"),
            "lock": str(self.dir / "run/lock"),
            "alerts": str(self.dir / "log/alerts.jsonl"),
            "honeypot": str(self.dir / "log/honeypot.jsonl"),
            "blocks": str(self.dir / "log/blocks.jsonl"),
        }
        self.policy.write_text(json.dumps(doc), encoding="utf-8")

    def options(self, **overrides):
        values = {
            "policy_path": str(self.policy),
            "nft_path": str(self.nft),
        }
        values.update(overrides)
        return ApplyOptions(**values)

    def test_denylist_filters_out_admin_allow_cidrs(self):
        denylist_path = self.dir / "run/denylist.json"
        denylist_path.parent.mkdir(parents=True, exist_ok=True)
        denylist_path.write_text(json.dumps({
            "version": 2,
            "entries": [
                {"ip": "198.51.100.42", "expires": 4000000000},
                {"ip": "203.0.113.99", "expires": 4000000000},
            ],
        }), encoding="utf-8")
        target = build_target(self.options())
        v4_set = next(
            cmd["add"]["set"] for cmd in target.ruleset["nftables"]
            if cmd.get("add", {}).get("set", {}).get("name") == "denylist_v4"
        )
        self.assertEqual(v4_set.get("elem"), ["203.0.113.99"])

    def test_safe_apply_confirm_and_rollback_restore_previous_table(self):
        first = apply(self.options())
        self.assertEqual(first["status"], "ok")
        fp_before = (self.dir / "run/fingerprint").read_text(encoding="utf-8")
        state_before = self.state.read_text(encoding="utf-8")

        self.write_policy(tcp=[22, 80, 443])
        second = apply(self.options(safe_apply=True, confirm_timeout=30))
        self.assertEqual(second["status"], "ok")
        self.assertTrue(second["pending_confirmation"])
        rb_path = pathlib.Path(second["rollback_path"])
        self.assertTrue(rb_path.exists())
        self.assertNotEqual(self.state.read_text(encoding="utf-8"), state_before)

        rb_res = rollback_apply(self.options())
        self.assertEqual(rb_res["status"], "ok")
        self.assertFalse(rb_path.exists())
        self.assertEqual(
            (self.dir / "run/fingerprint").read_text(encoding="utf-8"),
            fp_before,
        )
        self.assertIn("80", self.state.read_text(encoding="utf-8"))
        self.assertNotIn("443", self.state.read_text(encoding="utf-8"))

        # Second safe-apply followed by explicit confirm clears rollback snapshot.
        third = apply(self.options(safe_apply=True, confirm_timeout=30))
        self.assertTrue(third["pending_confirmation"])
        conf = confirm_apply(self.options())
        self.assertTrue(conf["confirmed"])
        self.assertFalse(pathlib.Path(third["rollback_path"]).exists())

    def test_post_apply_verification_failure_rolls_back_automatically(self):
        apply(self.options())
        before_state = self.state.read_text(encoding="utf-8")

        self.write_policy(tcp=[22, 80, 8443])
        with mock.patch("snorpy.sync._verify_applied_table", side_effect=NftError("broken table")):
            with self.assertRaises(NftError) as ctx:
                apply(self.options(safe_apply=True, confirm_timeout=30))
        self.assertIn("rolled back", str(ctx.exception))
        # Kernel state was restored to port [22, 80] without 8443.
        after_state = self.state.read_text(encoding="utf-8")
        self.assertNotIn("8443", after_state)
        self.assertEqual(
            nft.snapshot_from_json(json.loads(before_state)).rules,
            nft.snapshot_from_json(json.loads(after_state)).rules,
        )

    def test_active_ssh_session_guard_rejects_blocking_client_or_port(self):
        with mock.patch.dict(os.environ, {"SSH_CONNECTION": "203.0.113.5 54321 192.0.2.1 22"}):
            # Allowed port 22 passes.
            build_target(self.options(preserve_active_ssh=True))
            # Blocking active SSH client via inline_drop fails.
            self.write_policy(tcp=[22, 80], inline_drop=["203.0.113.0/24"])
            with self.assertRaises(ValidationError):
                build_target(self.options(preserve_active_ssh=True))

        with mock.patch.dict(os.environ, {"SSH_CONNECTION": "203.0.113.5 54321 192.0.2.1 22222"}):
            self.write_policy(tcp=[22, 80])
            with self.assertRaises(ValidationError):
                build_target(self.options(preserve_active_ssh=True))

    def test_cli_wait_auto_rolls_back_when_unconfirmed(self):
        apply(self.options())
        self.write_policy(tcp=[22, 80, 9000])
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch("select.select", return_value=([], [], [])):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.main([
                    "apply",
                    "--policy", str(self.policy),
                    "--nft", str(self.nft),
                    "--safe-apply",
                    "--confirm-timeout", "1",
                    "--wait",
                ])
        self.assertEqual(rc, 4)
        self.assertNotIn("9000", self.state.read_text(encoding="utf-8"))

    def test_preflight_detects_socket_and_firewall_manager_conflicts(self):
        policy = validate_policy_doc(base_server_doc())

        def fake_run(cmd, timeout=2):
            if cmd[:2] == ["systemctl", "is-active"] and cmd[2] in ("firewalld", "ufw"):
                return 0, "active\n", ""
            if cmd[1:] == ["list", "tables"]:
                return 0, "table ip docker\ntable inet firewalld\n", ""
            return 3, "", ""

        def fake_exists(path):
            return path in ("/run/docker.sock", "/run/ufw.lock")

        report = preflight.run_preflight(
            policy,
            nft_path="nft",
            listener_probe=lambda: [("0.0.0.0", 2222)],
            runner=fake_run,
            path_exists=fake_exists,
        )
        self.assertTrue(report["ok"])  # collision_policy=skip warns instead of erroring
        self.assertTrue(report["has_conflicts"])
        managers = {item["manager"] for item in report["firewall_managers"]}
        self.assertEqual(managers, {"firewalld", "ufw", "docker"})
        self.assertEqual(len(report["socket_conflicts"]), 1)

        with mock.patch("snorpy.sync.run_preflight", return_value=report):
            with self.assertRaises(ValidationError):
                apply(self.options(strict_preflight=True))

    def test_cli_revert_after_spawns_detached_timer_or_confirms(self):
        apply(self.options())
        self.write_policy(tcp=[22, 80, 9001])
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch("snorpy.cli._spawn_revert_timer") as spawn_mock:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.main([
                    "apply",
                    "--policy", str(self.policy),
                    "--nft", str(self.nft),
                    "--revert-after", "15",
                ])
        self.assertEqual(rc, 0)
        spawn_mock.assert_called_once()
        payload = json.loads(err.getvalue().splitlines()[-1])
        self.assertTrue(payload["pending_confirmation"])
        self.assertEqual(payload["confirm_timeout"], 15)


class ListenersHoneypotAndBoundsTests(unittest.TestCase):
    def test_parse_proc_net_tcp_v4_and_v6(self):
        packed_v4 = struct.unpack("=I", socket.inet_pton(socket.AF_INET, "127.0.0.1"))[0]
        v4_text = (
            "  sl  local_address rem_address   st\n"
            f"   0: {packed_v4:08X}:0016 00000000:0000 0A\n"
            f"   1: {packed_v4:08X}:1F90 00000000:0000 01\n"
        )
        parsed_v4 = listeners.parse_proc_net_tcp(v4_text, 4, states=("0A",))
        self.assertEqual(len(parsed_v4), 1)
        self.assertEqual(parsed_v4[0]["local_ip"], "127.0.0.1")
        self.assertEqual(parsed_v4[0]["local_port"], 22)

        raw_v6 = socket.inet_pton(socket.AF_INET6, "::1")
        w = struct.unpack("=4I", raw_v6)
        v6_hex = "".join(f"{word:08X}" for word in w)
        v6_text = (
            "  sl  local_address rem_address   st\n"
            f"   0: {v6_hex}:08AE 00000000000000000000000000000000:0000 0A\n"
        )
        parsed_v6 = listeners.parse_proc_net_tcp(v6_text, 6, states=("0A",))
        self.assertEqual(len(parsed_v6), 1)
        self.assertEqual(parsed_v6[0]["local_ip"], "::1")
        self.assertEqual(parsed_v6[0]["local_port"], 2222)

    def test_honeypot_collision_policy_fail_and_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = str(pathlib.Path(tmp) / "hp.jsonl")
            probe = lambda: [("0.0.0.0", 22), ("127.0.0.1", 2222)]

            strict = Honeypot(
                bind="0.0.0.0", ports=[2222, 2323], log_path=log_path,
                banner=b"SSH-2.0-test\r\n", read_timeout=0.5, max_read=64,
                rate_limit=5, rate_window=60.0, role="edge",
                collision_policy="fail", listener_probe=probe,
            )
            with self.assertRaises(RuntimeError):
                strict.resolve_ports()

            skipper = Honeypot(
                bind="0.0.0.0", ports=[2222, 2323], log_path=log_path,
                banner=b"SSH-2.0-test\r\n", read_timeout=0.5, max_read=64,
                rate_limit=5, rate_window=60.0, role="edge",
                collision_policy="skip", listener_probe=probe,
            )
            with contextlib.redirect_stderr(io.StringIO()):
                bind_ports, skipped = skipper.resolve_ports()
            self.assertEqual(bind_ports, [2323])
            self.assertEqual(skipped, [2222])

    def test_honeypot_eaddrinuse_skipped_and_binds_remaining_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = str(pathlib.Path(tmp) / "hp.jsonl")
            # Occupy an ephemeral TCP port on 127.0.0.1 and pick a second free port.
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            sock.listen(1)
            busy_port = sock.getsockname()[1]
            self.addCleanup(sock.close)

            sock2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock2.bind(("127.0.0.1", 0))
            free_port = sock2.getsockname()[1]
            sock2.close()

            hp = Honeypot(
                bind="127.0.0.1", ports=[busy_port, free_port], log_path=log_path,
                banner=b"SSH-2.0-test\r\n", read_timeout=0.5, max_read=64,
                rate_limit=5, rate_window=60.0, role="edge",
                collision_policy="skip", listener_probe=lambda: [],
            )

            async def exercise():
                task = asyncio.create_task(hp.run())
                for _ in range(50):
                    if hp.stop_event is not None and hp.bound_ports:
                        break
                    await asyncio.sleep(0.02)
                hp.stop_event.set()
                await task

            with contextlib.redirect_stderr(io.StringIO()):
                asyncio.run(exercise())
            self.assertEqual(hp.bound_ports, [free_port])
            self.assertEqual(hp.skipped_ports, [busy_port])

    def test_honeypot_rate_table_and_log_rotation_are_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = pathlib.Path(tmp) / "hp.jsonl"
            hp = Honeypot(
                bind="127.0.0.1", ports=[2222], log_path=str(log_path),
                banner=b"SSH-2.0-test\r\n", read_timeout=0.5, max_read=64,
                rate_limit=5, rate_window=60.0, max_log_bytes=200,
            )
            for i in range(hp.RATE_TABLE_CAP + 250):
                ip = f"198.51.{(i >> 8) & 0xff}.{i & 0xff}"
                hp.rate_limited(ip)
            self.assertLessEqual(len(hp.rate), hp.RATE_TABLE_CAP)

            for i in range(6):
                hp.log_event({"event": "connect", "src_ip": f"203.0.113.{i}", "pad": "x" * 60})
            self.assertTrue(pathlib.Path(str(log_path) + ".1").exists())
            self.assertLess(log_path.stat().st_size, 400)

    def test_correlator_admin_cidrs_hit_window_cap_and_event_log_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            hp_log = base / "hp.jsonl"
            alerts_log = base / "alerts.jsonl"
            denylist_path = base / "denylist.json"
            event_log = base / "blocks.jsonl"
            hp_log.write_text("", encoding="utf-8")
            alerts_log.write_text("", encoding="utf-8")
            denylist_path.write_text(json.dumps({
                "version": 2,
                "entries": [
                    {"ip": "198.51.100.25", "expires": 4000000000},
                    {"ip": "203.0.113.25", "expires": 4000000000},
                ],
            }), encoding="utf-8")

            with contextlib.redirect_stderr(io.StringIO()):
                worker = Correlator(CorrelatorConfig(
                    honeypot_log=str(hp_log),
                    alerts_log=str(alerts_log),
                    output_path=str(denylist_path),
                    event_log=str(event_log),
                    ttl=300,
                    max_entries=10,
                    allowlist=(),
                    sources=("honeypot", "alerts"),
                    block_on_honeypot_tag=False,
                    dry_run=False,
                    apply_enabled=False,
                    apply_interval=5.0,
                    policy_path="/etc/ravelin/policy.yaml",
                    min_hits=5,
                    hit_window_seconds=60,
                    admin_allow_cidrs=("198.51.100.0/24",),
                    max_event_log_bytes=200,
                ))
                # Admin CIDR entry loaded from stale denylist must be purged and flagged dirty.
                self.assertNotIn("198.51.100.25", worker.entries)
                self.assertIn("203.0.113.25", worker.entries)
                self.assertTrue(worker.dirty)
                self.assertFalse(worker.add("198.51.100.77", "honeypot", now=1000.0))

                # Flood hit_windows beyond cap (max(4096, max_entries*4) == 4096).
                for i in range(4300):
                    ip = f"203.{(i >> 8) & 0xff}.{i & 0xff}.1"
                    worker._record_hit(ip, "honeypot", 5, 60, 1000.0 + (i * 0.001))
                self.assertLessEqual(len(worker.hit_windows), 4096)

                # Trigger event log rotation.
                for i in range(6):
                    worker.add(f"203.0.113.{100 + i}", "honeypot", now=1000.0)
                self.assertTrue(pathlib.Path(str(event_log) + ".1").exists())

    def test_banner_profiles_and_length_bounds(self):
        doc = base_server_doc()
        doc["honeypot"]["banner_profile"] = "redis"
        doc["honeypot"].pop("banner", None)
        parsed = validate_policy_doc(doc)
        self.assertEqual(parsed.honeypot.banner, "-ERR operation not permitted")

        doc_bad_prof = base_server_doc()
        doc_bad_prof["honeypot"]["banner_profile"] = "unknown"
        with self.assertRaises(ValidationError):
            validate_policy_doc(doc_bad_prof)

        doc_long = base_server_doc()
        doc_long["honeypot"]["banner"] = "A" * (MAX_BANNER_BYTES + 10)
        with self.assertRaises(ValidationError):
            validate_policy_doc(doc_long)

        doc_ctrl = base_server_doc()
        doc_ctrl["honeypot"]["banner"] = "SSH-\x07"
        with self.assertRaises(ValidationError):
            validate_policy_doc(doc_ctrl)

        bounded = resolve_banner("X" * 500)
        self.assertLessEqual(len(bounded), MAX_BANNER_BYTES)
        self.assertTrue(bounded.endswith(b"\r\n"))

    def test_subnet_dampening_and_escalation_v4_v6(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            hp_log = base / "hp.jsonl"
            alerts_log = base / "alerts.jsonl"
            denylist_path = base / "denylist.json"
            event_log = base / "blocks.jsonl"
            hp_log.write_text("", encoding="utf-8")
            alerts_log.write_text("", encoding="utf-8")

            with contextlib.redirect_stderr(io.StringIO()):
                # Mode 1: dampen churn without /24 escalation.
                cap_worker = Correlator(CorrelatorConfig(
                    honeypot_log=str(hp_log), alerts_log=str(alerts_log),
                    output_path=str(denylist_path), event_log=str(event_log),
                    ttl=120, max_entries=50, allowlist=(),
                    sources=("honeypot",), block_on_honeypot_tag=False,
                    dry_run=False, apply_enabled=False, apply_interval=5.0,
                    policy_path="/etc/ravelin/policy.yaml",
                    subnet_dampen_threshold=3, subnet_window_seconds=300,
                    subnet_escalate=False,
                ))
                self.assertTrue(cap_worker.add("203.0.113.10", "honeypot", now=1000.0))
                self.assertTrue(cap_worker.add("203.0.113.11", "honeypot", now=1001.0))
                self.assertFalse(cap_worker.add("203.0.113.12", "honeypot", now=1002.0))
                self.assertEqual(len(cap_worker.entries), 2)

                # Mode 2: escalate /24 and /64 subnets safely while preserving admin CIDRs.
                esc_worker = Correlator(CorrelatorConfig(
                    honeypot_log=str(hp_log), alerts_log=str(alerts_log),
                    output_path=str(denylist_path), event_log=str(event_log),
                    ttl=120, max_entries=50, allowlist=(),
                    sources=("honeypot",), block_on_honeypot_tag=False,
                    dry_run=False, apply_enabled=False, apply_interval=5.0,
                    policy_path="/etc/ravelin/policy.yaml",
                    admin_allow_cidrs=("198.51.100.1/32",),
                    subnet_dampen_threshold=3, subnet_window_seconds=300,
                    subnet_escalate=True,
                ))
                esc_worker.add("203.0.113.10", "honeypot", now=1000.0)
                esc_worker.add("203.0.113.11", "honeypot", now=1001.0)
                esc_worker.add("203.0.113.12", "honeypot", now=1002.0)
                self.assertIn("203.0.113.0/24", esc_worker.entries)
                self.assertNotIn("203.0.113.10", esc_worker.entries)

                # IPv6 /64 escalation
                esc_worker.add("2001:db8:dead::1", "honeypot", now=1000.0)
                esc_worker.add("2001:db8:dead::2", "honeypot", now=1001.0)
                esc_worker.add("2001:db8:dead::3", "honeypot", now=1002.0)
                self.assertIn("2001:db8:dead::/64", esc_worker.entries)

                # Subnet containing admin_allow_cidrs (198.51.100.1/32) must NOT escalate to /24.
                esc_worker.add("198.51.100.10", "honeypot", now=1000.0)
                esc_worker.add("198.51.100.11", "honeypot", now=1001.0)
                esc_worker.add("198.51.100.12", "honeypot", now=1002.0)
                self.assertNotIn("198.51.100.0/24", esc_worker.entries)

                esc_worker.write_output(now=1002.0)
                loaded = denylist.load_ips(str(denylist_path), now=1002.0)
                self.assertIn("203.0.113.0/24", loaded)
                self.assertIn("2001:db8:dead::/64", loaded)

    def test_repeat_offender_cooldown_and_ttl_escalation(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            hp_log = base / "hp.jsonl"
            alerts_log = base / "alerts.jsonl"
            denylist_path = base / "denylist.json"
            event_log = base / "blocks.jsonl"
            hp_log.write_text("", encoding="utf-8")
            alerts_log.write_text("", encoding="utf-8")

            with contextlib.redirect_stderr(io.StringIO()):
                worker = Correlator(CorrelatorConfig(
                    honeypot_log=str(hp_log), alerts_log=str(alerts_log),
                    output_path=str(denylist_path), event_log=str(event_log),
                    ttl=60, max_entries=50, allowlist=(),
                    sources=("honeypot",), block_on_honeypot_tag=False,
                    dry_run=False, apply_enabled=False, apply_interval=5.0,
                    policy_path="/etc/ravelin/policy.yaml",
                    cooldown_seconds=30, repeat_ttl_multiplier=2,
                    max_ttl_seconds=600,
                ))
                self.assertTrue(worker.add("203.0.113.88", "honeypot", now=1000.0))
                self.assertEqual(worker.entries["203.0.113.88"].expires, 1060.0)
                worker.dirty = False
                # Within 30s cooldown: dampened, no churn.
                self.assertFalse(worker.add("203.0.113.88", "honeypot", now=1010.0))
                self.assertFalse(worker.dirty)

                # Expire and re-offend -> strike 2 doubles TTL to 120s.
                worker.evict(now=1060.0)
                self.assertNotIn("203.0.113.88", worker.entries)
                self.assertTrue(worker.add("203.0.113.88", "honeypot", now=1070.0))
                self.assertEqual(worker.entries["203.0.113.88"].strikes, 2)
                self.assertEqual(worker.entries["203.0.113.88"].expires, 1190.0)

    def test_forwarding_schema_validation(self):
        doc = base_server_doc()
        doc["forwarding"] = {
            "enabled": True,
            "sources": ["alerts", "blocks"],
            "queue_size": 128,
            "journald": {"enabled": True},
            "syslog": {"enabled": True, "address": "/dev/log", "tag": "ravelin"},
            "webhook": {"enabled": True, "url": "https://siem.example/hook", "timeout_ms": 2000},
        }
        parsed = validate_policy_doc(doc)
        self.assertTrue(parsed.forwarding.enabled)
        self.assertEqual(parsed.forwarding.queue_size, 128)
        self.assertTrue(parsed.forwarding.webhook.enabled)

        doc_bad = base_server_doc()
        doc_bad["forwarding"] = {
            "enabled": True,
            "webhook": {"enabled": True, "url": "ftp://invalid"},
        }
        with self.assertRaises(ValidationError):
            validate_policy_doc(doc_bad)


class HardeningEdgeCaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = pathlib.Path(self.tmp.name)
        self.run_dir = self.base / "run"
        self.log_dir = self.base / "log"
        self.run_dir.mkdir()
        self.log_dir.mkdir()
        self.policy = self.base / "policy.yaml"
        self.state = self.base / "nft-state.json"
        self.batch_log = self.base / "batches.jsonl"
        self.nft = self.base / "fake-nft"
        self.nft.write_text(
            FAKE_NFT.format(state=str(self.state), log=str(self.batch_log)),
            encoding="utf-8",
        )
        os.chmod(self.nft, 0o755)

    def write_policy(self, **overrides):
        doc = base_server_doc()
        doc["paths"] = {
            "runtime_dir": str(self.run_dir),
            "rules": str(self.run_dir / "rules.json"),
            "runtime": str(self.run_dir / "runtime.json"),
            "denylist": str(self.run_dir / "denylist.json"),
            "fingerprint": str(self.run_dir / ".fingerprint"),
            "lock": str(self.run_dir / "apply.lock"),
            "alerts": str(self.log_dir / "alerts.jsonl"),
            "honeypot": str(self.log_dir / "honeypot.jsonl"),
            "blocks": str(self.log_dir / "blocks.jsonl"),
        }
        doc.update(overrides)
        self.policy.write_text(json.dumps(doc), encoding="utf-8")

    def options(self, **extra):
        return ApplyOptions(policy_path=str(self.policy), nft_path=str(self.nft), **extra)

    def test_ipv6_link_local_and_v4_mapped_ssh_and_admin_exemptions(self):
        # Link-local with interface zone ID (%eth0) and IPv4-mapped (::ffff:) both parse cleanly.
        with mock.patch.dict(os.environ, {"SSH_CONNECTION": "fe80::1234%eth0 54321 fe80::1%eth0 2222"}):
            self.assertEqual(listeners.active_ssh_connection(), ("fe80::1234", 2222))
        with mock.patch.dict(os.environ, {"SSH_CONNECTION": "::ffff:203.0.113.5 54321 ::ffff:192.0.2.1 2222"}):
            self.assertEqual(listeners.active_ssh_connection(), ("203.0.113.5", 2222))

        # Active non-default SSH port (2222) and IPv4-mapped client IP are protected from inline_drop,
        # drop/block rules, and existing denylist entries during target build.
        self.write_policy(
            admin_allow_cidrs=["::ffff:198.51.100.0/120", "fe80::1%eth0"],
            protected_ports={"tcp": [2222], "udp": []},
            allow={"inbound_tcp": [2222, 80], "inbound_udp": [], "icmp": True, "dhcpv6": True},
            honeypot={"enabled": True, "role": "edge", "ports": [8080], "collision_policy": "skip"},
        )
        denylist_path = self.run_dir / "denylist.json"
        denylist.write_entries(
            str(denylist_path),
            [
                denylist.BlockEntry("203.0.113.5", 9999999999, "honeypot"),
                denylist.BlockEntry("::ffff:198.51.100.42", 9999999999, "honeypot"),
                denylist.BlockEntry("203.0.113.99", 9999999999, "honeypot"),
            ],
            now=1000.0,
        )
        with mock.patch.dict(os.environ, {"SSH_CONNECTION": "::ffff:203.0.113.5 54321 ::ffff:192.0.2.1 2222"}):
            target = build_target(self.options(preserve_active_ssh=True))
        state = nft.target_state(target.ruleset)
        sets = {s["name"]: s.get("elem", []) for s in state["sets"]}
        self.assertEqual(sets["denylist_v4"], ["203.0.113.99"])
        self.assertEqual(sets["denylist_v6"], [])

        # Correlator skips IPv4-mapped addresses matching admin_allow_cidrs and link-local %zone.
        hp_log = self.log_dir / "hp.jsonl"
        alerts_log = self.log_dir / "alerts.jsonl"
        hp_log.write_text("", encoding="utf-8")
        alerts_log.write_text("", encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()):
            worker = Correlator(CorrelatorConfig(
                honeypot_log=str(hp_log), alerts_log=str(alerts_log),
                output_path=str(denylist_path), event_log=str(self.log_dir / "blocks.jsonl"),
                ttl=300, max_entries=100, allowlist=(),
                sources=("honeypot",), block_on_honeypot_tag=False,
                dry_run=False, apply_enabled=False, apply_interval=5.0,
                policy_path=str(self.policy),
                admin_allow_cidrs=("198.51.100.0/24",),
            ))
            self.assertFalse(worker.add("::ffff:198.51.100.9", "honeypot", now=1000.0))
            self.assertFalse(worker.add("fe80::99%eth0", "honeypot", now=1000.0))
            self.assertTrue(worker.add("::ffff:203.0.113.77", "honeypot", now=1000.0))
            self.assertIn("203.0.113.77", worker.entries)

    def test_preflight_separates_hard_blockers_from_informational_warnings(self):
        self.write_policy()
        policy = load_policy(str(self.policy))

        # Docker alone + collision_policy=skip yields informational warnings only (no blockers).
        def docker_only_run(cmd, timeout=2):
            if cmd[:2] == ["systemctl", "is-active"] and cmd[2] == "docker":
                return 0, "active\n", ""
            return 3, "", ""

        warn_report = preflight.run_preflight(
            policy,
            nft_path=str(self.nft),
            listener_probe=lambda: [("0.0.0.0", 2222)],
            runner=docker_only_run,
            path_exists=lambda p: p == "/run/docker.sock",
        )
        self.assertTrue(warn_report["ok"])
        self.assertFalse(warn_report["has_blockers"])
        self.assertTrue(warn_report["has_warnings"])
        self.assertEqual(warn_report["blockers"], [])
        self.assertEqual(len(warn_report["warnings"]), 2)

        with mock.patch("snorpy.sync.run_preflight", return_value=warn_report):
            apply(self.options(strict_preflight=True))

        # firewalld active becomes a hard blocker.
        def firewalld_run(cmd, timeout=2):
            if cmd[:2] == ["systemctl", "is-active"] and cmd[2] == "firewalld":
                return 0, "active\n", ""
            return 3, "", ""

        blocker_report = preflight.run_preflight(
            policy,
            nft_path=str(self.nft),
            listener_probe=lambda: [],
            runner=firewalld_run,
            path_exists=lambda p: False,
        )
        self.assertTrue(blocker_report["has_blockers"])
        self.assertEqual(len(blocker_report["blockers"]), 1)
        self.assertIn("firewalld", blocker_report["blockers"][0])
        with mock.patch("snorpy.sync.run_preflight", return_value=blocker_report):
            with self.assertRaises(ValidationError):
                apply(self.options(strict_preflight=True))

    def test_revert_timer_does_not_rollback_superseded_reload(self):
        self.write_policy()
        apply(self.options())
        rb_path = self.run_dir / "rollback.json"
        rb_path.write_text(
            json.dumps({"saved_at": 2000.0, "deadline": 2000.0, "target_fingerprint": "new"}),
            encoding="utf-8",
        )
        args = cli.parse_apply_args([
            "--policy", str(self.policy),
            "--nft", str(self.nft),
            "--rollback-file", str(rb_path),
            "--revert-timer", "1",
            "--revert-expected-saved-at", "1000.0",
        ])
        with mock.patch("snorpy.cli.rollback_apply") as rb_mock:
            rc = cli._run_revert_timer(args)
        self.assertEqual(rc, 0)
        rb_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
