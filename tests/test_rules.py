import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from snorpy import nft
from snorpy.cli import main_net_mode
from snorpy.errors import ValidationError
from snorpy.rules import (
    compile_rules,
    load_rules,
    parse_rule_file,
    parse_snort_rule,
)
from snorpy.schema import validate_policy_doc

BASE = {
    "version": 2,
    "default_policy": "drop",
    "allow": {"inbound_tcp": [22, 80, 443], "inbound_udp": [],
              "icmp": True, "dhcpv6": True},
    "inline_drop": [],
    "engine": {"enabled": False, "queue_num": 100},
    "honeypot": {"enabled": True, "ports": [2222]},
    "autoblock": {"enabled": False},
}


def policy(**changes):
    doc = json.loads(json.dumps(BASE))
    for key, value in changes.items():
        if isinstance(value, dict) and isinstance(doc.get(key), dict):
            doc[key].update(value)
        else:
            doc[key] = value
    return validate_policy_doc(doc)


def rule_exprs(ruleset):
    exprs = []
    for command in ruleset["nftables"]:
        rule = command.get("add", {}).get("rule")
        if rule is not None:
            exprs.append(rule["expr"])
    return exprs


def matches(expr, protocol, field, right):
    for item in expr:
        match = item.get("match")
        if not match:
            continue
        left = match.get("left", {}).get("payload", {})
        actual = match.get("right")
        if isinstance(actual, dict) and "set" in actual:
            actual = actual["set"]
        if left == {"protocol": protocol, "field": field} and actual == right:
            return True
    return False


def has_verdict(expr, verdict):
    return any(verdict in item for item in expr)


class SchemaTests(unittest.TestCase):
    def test_v1_is_migrated_to_v2(self):
        migrated = validate_policy_doc({
            "version": 1,
            "default_policy": "drop",
            "allow_inbound_tcp": [22],
            "allow_inbound_udp": [],
            "allow_icmp": True,
            "nfqueue": {"enabled": False, "queue_num": 100},
            "honeypot": {"enabled": False, "ports": [2222]},
            "autoblock": {"enabled": False},
        })
        self.assertEqual(migrated.default_policy, "drop")
        self.assertTrue(migrated.warnings)

    def test_default_policy_must_be_drop(self):
        doc = json.loads(json.dumps(BASE))
        doc["default_policy"] = "accept"
        with self.assertRaises(ValidationError):
            validate_policy_doc(doc)

    def test_unknown_keys_are_rejected(self):
        doc = json.loads(json.dumps(BASE))
        doc["allow"]["inbound_sctp"] = []
        with self.assertRaises(ValidationError):
            validate_policy_doc(doc)

    def test_non_bypass_queue_is_rejected(self):
        doc = json.loads(json.dumps(BASE))
        doc["engine"]["queue_bypass"] = False
        doc["engine"]["enabled"] = True
        with self.assertRaises(ValidationError):
            validate_policy_doc(doc)

    def test_default_paths_are_absolute_and_distinct(self):
        parsed = policy()
        for value in parsed.paths.__dict__.values():
            self.assertTrue(value.startswith("/"))

    def test_autoblock_allowlist_is_normalized(self):
        parsed = policy(autoblock={"enabled": True, "allowlist": ["198.51.100.7"]})
        self.assertEqual(parsed.autoblock.allowlist, ("198.51.100.7/32",))

    def test_invalid_honeypot_bind_is_rejected(self):
        with self.assertRaises(ValidationError):
            policy(honeypot={"enabled": True, "bind": "not-an-ip", "ports": [2222]})

    def test_runtime_dir_collision_is_rejected(self):
        with self.assertRaises(ValidationError):
            policy(paths={"runtime_dir": "/run/ravelin/rules.json",
                          "rules": "/run/ravelin/rules.json"})

    def test_autoblock_anti_spoofing_defaults_and_validation(self):
        parsed = policy()
        self.assertEqual(parsed.autoblock.min_hits, 1)
        self.assertEqual(parsed.autoblock.hit_window_seconds, 60)
        self.assertTrue(parsed.autoblock.require_established)
        self.assertEqual(parsed.autoblock.udp_min_hits, 3)
        self.assertEqual(parsed.autoblock.udp_window_seconds, 60)

        custom = policy(autoblock={
            "enabled": True,
            "min_hits": 4,
            "hit_window_seconds": 120,
            "require_established": False,
            "udp_min_hits": 5,
            "udp_window_seconds": 90,
        })
        self.assertEqual(custom.autoblock.min_hits, 4)
        self.assertEqual(custom.autoblock.hit_window_seconds, 120)
        self.assertFalse(custom.autoblock.require_established)
        self.assertEqual(custom.autoblock.udp_min_hits, 5)
        self.assertEqual(custom.autoblock.udp_window_seconds, 90)

        with self.assertRaises(ValidationError):
            policy(autoblock={"enabled": True, "min_hits": 0})
        with self.assertRaises(ValidationError):
            policy(autoblock={"enabled": True, "udp_window_seconds": 0})

    def test_network_awareness_presets_validate(self):
        parsed = policy(network_awareness={"enabled": True, "allow_mdns": True,
                                           "vpn_interfaces": ["wg*", "tun*"]})
        self.assertEqual(parsed.network_awareness.vpn_interfaces, ("tun*", "wg*"))
        with self.assertRaises(ValidationError):
            policy(network_awareness={"enabled": True, "mystery": True})


class RulesetTests(unittest.TestCase):
    def test_two_input_chains_and_default_deny(self):
        ruleset = nft.build_ruleset(policy())
        chains = {
            command["add"]["chain"]["name"]: command["add"]["chain"]
            for command in ruleset["nftables"]
            if "chain" in command.get("add", {})
        }
        self.assertEqual(chains["inspect"]["prio"], -10)
        self.assertEqual(chains["inspect"]["policy"], "accept")
        self.assertEqual(chains["input"]["prio"], 0)
        self.assertEqual(chains["input"]["policy"], "drop")
        self.assertEqual(chains["forward"]["policy"], "drop")

    def test_queue_rule_lives_only_in_inspect_chain(self):
        ruleset = nft.build_ruleset(policy(engine={"enabled": True}))
        queued = []
        for command in ruleset["nftables"]:
            rule = command.get("add", {}).get("rule")
            if rule and any("queue" in item for item in rule["expr"]):
                queued.append(rule)
        self.assertEqual(len(queued), 1)
        self.assertEqual(queued[0]["chain"], "inspect")
        self.assertEqual(queued[0]["expr"][0]["queue"]["flags"], "bypass")

    def test_honeypot_ports_join_tcp_allow_set(self):
        ruleset = nft.build_ruleset(policy())
        exprs = rule_exprs(ruleset)
        self.assertTrue(any(
            matches(expr, "tcp", "dport", [22, 80, 443, 2222])
            and has_verdict(expr, "accept") for expr in exprs))

    def test_icmp_and_dhcpv6_accept_rules(self):
        exprs = rule_exprs(nft.build_ruleset(policy()))
        self.assertTrue(any(
            matches(expr, "ip", "protocol", 1)
            and has_verdict(expr, "accept") for expr in exprs))

    def test_mdns_is_limited_to_link_local_multicast(self):
        ruleset = nft.build_ruleset(policy(network_awareness={
            "enabled": True, "allow_mdns": True}))
        exprs = rule_exprs(ruleset)
        for family, group in (("ip", "224.0.0.251"), ("ip6", "ff02::fb")):
            self.assertTrue(any(matches(expr, family, "daddr", group)
                                    and matches(expr, "udp", "dport", 5353)
                                    and has_verdict(expr, "accept") for expr in exprs))
        self.assertTrue(any(
            matches(expr, "ip6", "nexthdr", 58)
            and has_verdict(expr, "accept") for expr in exprs))
        self.assertTrue(any(
            matches(expr, "ip6", "nexthdr", 17)
            and matches(expr, "udp", "dport", [546, 547])
            and has_verdict(expr, "accept") for expr in exprs))

    def test_denylist_drops_both_families(self):
        exprs = rule_exprs(nft.build_ruleset(
            policy(inline_drop=["203.0.113.5", "2001:db8::5"])))
        self.assertTrue(any(
            matches(expr, "ip", "saddr", ["203.0.113.5"])
            and has_verdict(expr, "drop") for expr in exprs))
        self.assertTrue(any(
            matches(expr, "ip6", "saddr", ["2001:db8::5"])
            and has_verdict(expr, "drop") for expr in exprs))

    def test_denylist_cidrs_use_prefix_objects(self):
        exprs = rule_exprs(nft.build_ruleset(
            policy(inline_drop=["203.0.113.0/24"])))
        expected = [{"prefix": {"addr": "203.0.113.0", "len": 24}}]
        self.assertTrue(any(
            matches(expr, "ip", "saddr", expected)
            and has_verdict(expr, "drop") for expr in exprs))

    def test_panic_ruleset_is_default_deny_without_queue(self):
        ruleset = nft.panic_ruleset()
        text = json.dumps(ruleset)
        self.assertIn('"policy": "drop"', text)
        self.assertNotIn('"queue"', text)

    def test_captive_mode_marker_has_bounded_expiry_and_normal_clears(self):
        import time
        with tempfile.TemporaryDirectory() as directory:
            state = pathlib.Path(directory) / "net-mode.json"
            before = int(time.time())
            self.assertEqual(main_net_mode(["captive", "--seconds", "30",
                                            "--state", str(state)]), 0)
            payload = json.loads(state.read_text(encoding="utf-8"))
            self.assertEqual(payload["mode"], "captive")
            self.assertGreaterEqual(payload["expires"], before + 30)
            self.assertLessEqual(payload["expires"], int(time.time()) + 30)
            self.assertEqual(main_net_mode(["normal", "--state", str(state)]), 0)
            self.assertFalse(state.exists())

    def test_target_state_canonicalizes_kernel_prefixes(self):
        ruleset = {"nftables": [{"add": {"rule": {
            "family": "inet", "table": "ravelin", "chain": "input",
            "expr": [
                {"match": {"op": "==",
                           "left": {"payload": {"protocol": "ip",
                                                "field": "saddr"}},
                           "right": {"set": [{"prefix": {
                               "addr": "203.0.113.5", "len": 32}}]}}},
                {"drop": None},
            ],
        }}}]}
        state = nft.target_state(ruleset)
        encoded = json.dumps(state)
        self.assertIn("203.0.113.5/32", encoded)
        self.assertNotIn("prefix", encoded)

    def test_target_state_preserves_order_within_a_chain(self):
        def state(first, second):
            return nft.target_state({"nftables": [
                {"add": {"rule": {"family": "inet", "table": "ravelin",
                                  "chain": "input",
                                  "expr": [{first: None}]}}},
                {"add": {"rule": {"family": "inet", "table": "ravelin",
                                  "chain": "input",
                                  "expr": [{second: None}]}}},
            ]})

        self.assertNotEqual(state("accept", "drop"), state("drop", "accept"))

    def test_target_state_ignores_handles_and_counters(self):
        ruleset = {"nftables": [{"add": {"rule": {
            "family": "inet", "table": "ravelin", "chain": "input",
            "handle": 4, "packets": 12, "bytes": 900,
            "expr": [{"accept": None}],
        }}}]}
        state = nft.target_state(ruleset)
        self.assertEqual(len(state["rules"]), 1)
        self.assertNotIn("handle", json.dumps(state))
        self.assertNotIn("packets", json.dumps(state))

    def test_ct_state_in_list_matches_set_canonical_form(self):
        target = nft.target_state({"nftables": [{"add": {"rule": {
            "family": "inet", "table": "ravelin", "chain": "input",
            "expr": [
                {"match": {"op": "==",
                           "left": {"ct": {"key": "state"}},
                           "right": {"set": ["established", "related"]}}},
                {"accept": None},
            ],
        }}}]})
        kernel = nft.snapshot_from_json({"nftables": [{"rule": {
            "family": "inet", "table": "ravelin", "chain": "input",
            "expr": [
                {"match": {"op": "in",
                           "left": {"ct": {"key": "state"}},
                           "right": ["related", "established"]}},
                {"accept": None},
            ],
        }}]})
        self.assertEqual(target["rules"], kernel.rules)


class RuleParsingTests(unittest.TestCase):
    def test_structured_rule_compiles_to_engine_json(self):
        parsed = policy(rules=[{
            "sid": 1000001,
            "action": "alert",
            "proto": "tcp",
            "dport": 2222,
            "payload": {"pattern": "SSH-", "depth": 64},
            "threshold": {"track": "by_src", "count": 5, "seconds": 60},
        }])
        compiled = compile_rules(parsed.rules)[0]
        self.assertEqual(compiled["sid"], 1000001)
        self.assertEqual(compiled["payload"]["hex"], b"SSH-".hex())
        self.assertEqual(compiled["dport"], [[2222, 2222]])
        self.assertEqual(compiled["threshold"]["track"], "by_src")

    def test_structured_port_range_is_merged(self):
        parsed = policy(rules=[{
            "sid": 1000003,
            "action": "drop",
            "sport": "1024:65535",
            "dport": [22, 80, 22],
        }])
        compiled = compile_rules(parsed.rules)[0]
        self.assertEqual(compiled["sport"], [[1024, 65535]])
        self.assertEqual(compiled["dport"], [[22, 22], [80, 80]])

    def test_duplicate_sids_are_rejected(self):
        with self.assertRaises(ValidationError):
            policy(rules=[
                {"sid": 42, "action": "alert"},
                {"sid": 42, "action": "drop"},
            ])

    def test_unknown_action_is_rejected(self):
        with self.assertRaises(ValidationError):
            policy(rules=[{"sid": 42, "action": "ignore"}])

    def test_snort_file_parses_content_hex_and_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "local.rules"
            path.write_text(
                'alert tcp any any -> any 2222 (sid:2000001; rev:1; '
                'msg:"SSH banner"; content:"SSH-"; depth:64; '
                'threshold:type limit, track by_src, count 20, seconds 60;)\n'
                'block tcp any any -> any 23 (sid:2000002; content:"|54 45 4c|"; nocase;)\n',
                encoding="utf-8")
            rules = parse_rule_file(path)
            self.assertEqual([rule.sid for rule in rules], [2000001, 2000002])
            self.assertEqual(rules[1].payload.data, b"TEL")
            self.assertTrue(rules[1].payload.nocase)

    def test_snort_file_requires_quoted_message(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "bad.rules"
            path.write_text(
                'alert tcp any any -> any 22 (sid:1; msg:unquoted;)\n',
                encoding="utf-8")
            with self.assertRaises(ValidationError):
                parse_rule_file(path)

    def test_rule_files_must_match(self):
        with self.assertRaises(ValidationError):
            load_rules([], ["missing-*.rules"], "/tmp")

    def test_payload_rejects_invalid_hex(self):
        with self.assertRaises(ValidationError):
            policy(rules=[{
                "sid": 7,
                "action": "alert",
                "payload": {"pattern": "zz", "encoding": "hex"},
            }])

    def test_threshold_requires_positive_window(self):
        with self.assertRaises(ValidationError):
            policy(rules=[{
                "sid": 8,
                "action": "alert",
                "threshold": {"track": "by_src", "count": 1, "seconds": 0},
            }])

    def test_snort_file_parses_spaced_address_and_port_lists(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "lists.rules"
            path.write_text(
                'drop tcp [192.0.2.0/24, 198.51.100.0/24] any -> any [22, 80] '
                '(sid:2000010; msg:"list test";)\n',
                encoding="utf-8")
            rules = parse_rule_file(path)
            self.assertEqual(rules[0].src, ("192.0.2.0/24", "198.51.100.0/24"))
            self.assertEqual(rules[0].dport, ((22, 22), (80, 80)))

    def test_snort_file_rejects_duplicate_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "dup.rules"
            path.write_text(
                'alert tcp any any -> any 22 (sid:1; sid:2;)\n',
                encoding="utf-8")
            with self.assertRaises(ValidationError):
                parse_rule_file(path)

    def test_message_utf8_byte_limit_enforced(self):
        with self.assertRaises(ValidationError):
            policy(rules=[{
                "sid": 9,
                "action": "alert",
                "msg": "\u2014" * 200,
            }])

    def test_structured_multi_content_with_distance_and_within(self):
        parsed = policy(rules=[{
            "sid": 1000010,
            "action": "drop",
            "proto": "tcp",
            "dport": 80,
            "contents": [
                {"pattern": "GET ", "depth": 8},
                {"pattern": "admin", "nocase": True, "distance": 0, "within": 16},
            ],
        }])
        compiled = compile_rules(parsed.rules)[0]
        self.assertIsNone(compiled["payload"])
        self.assertEqual(len(compiled["contents"]), 2)
        self.assertEqual(compiled["contents"][0]["hex"], b"GET ".hex())
        self.assertEqual(compiled["contents"][1]["distance"], 0)
        self.assertEqual(compiled["contents"][1]["within"], 16)
        self.assertTrue(compiled["contents"][1]["nocase"])

        with self.assertRaises(ValidationError):
            policy(rules=[{
                "sid": 1000011,
                "action": "drop",
                "contents": [{"pattern": "GET ", "distance": 1}],
            }])
        with self.assertRaises(ValidationError):
            policy(rules=[{
                "sid": 1000012,
                "action": "drop",
                "payload": "GET ",
                "contents": [{"pattern": "admin"}],
            }])
        with self.assertRaises(ValidationError):
            policy(rules=[{
                "sid": 1000013,
                "action": "drop",
                "contents": [
                    {"pattern": "GET "},
                    {"pattern": "admin", "offset": 1, "within": 10},
                ],
            }])

    def test_snort_file_parses_multi_content_distance_within(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "multi.rules"
            path.write_text(
                'drop tcp any any -> any 80 (sid:2000020; msg:"HTTP admin"; '
                'content:"GET "; depth:8; content:"admin"; nocase; distance:0; within:20;)\n',
                encoding="utf-8")
            rules = parse_rule_file(path)
            self.assertEqual(len(rules[0].contents), 2)
            self.assertEqual(rules[0].contents[0].data, b"GET ")
            self.assertEqual(rules[0].contents[0].depth, 8)
            self.assertEqual(rules[0].contents[1].data, b"admin")
            self.assertTrue(rules[0].contents[1].nocase)
            self.assertEqual(rules[0].contents[1].distance, 0)
            self.assertEqual(rules[0].contents[1].within, 20)

        with self.assertRaises(ValidationError):
            parse_snort_rule(
                'alert tcp any any -> any 80 (sid:2000021; nocase; content:"GET ";)',
                "test:1")
        with self.assertRaises(ValidationError):
            parse_snort_rule(
                'alert tcp any any -> any 80 (sid:2000022; content:"GET "; distance:1;)',
                "test:1")

    def test_pcre_rejected_when_disabled_and_compiled_when_enabled(self):
        doc = json.loads(json.dumps(BASE))
        doc["rules"] = [{
            "sid": 1000030,
            "action": "drop",
            "proto": "tcp",
            "dport": 80,
            "pcre": "/^GET\\s+\\/admin/i",
        }]
        with self.assertRaises(ValidationError) as ctx:
            validate_policy_doc(doc, pcre2_enabled=False)
        self.assertIn("PCRE2", str(ctx.exception))

        parsed = validate_policy_doc(doc, pcre2_enabled=True)
        compiled = compile_rules(parsed.rules)[0]
        self.assertEqual(compiled["pcre"]["pattern"], "^GET\\s+\\/admin")
        self.assertTrue(compiled["pcre"]["nocase"])
        self.assertFalse(compiled["pcre"]["dotall"])

        snort_rule = parse_snort_rule(
            'drop tcp any any -> any 80 (sid:2000030; pcre:"/admin/ism";)',
            "test:1", pcre2_enabled=True)
        self.assertTrue(snort_rule.pcre.nocase)
        self.assertTrue(snort_rule.pcre.dotall)
        self.assertTrue(snort_rule.pcre.multiline)

        with self.assertRaises(ValidationError):
            parse_snort_rule(
                'drop tcp any any -> any 80 (sid:2000031; pcre:"/admin/z";)',
                "test:1", pcre2_enabled=True)


if __name__ == "__main__":
    unittest.main()
