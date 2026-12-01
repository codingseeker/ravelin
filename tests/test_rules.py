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


ar = load_module("apply_rules_under_test", "python/apply_rules.py")
CANONICAL_AUTOBLOCK_PATH = ar.AUTOBLOCK_PATH

BASE_POLICY = {
    "version": 1,
    "default_policy": "drop",
    "allow_inbound_tcp": [22, 80, 443],
    "allow_inbound_udp": [],
    "allow_icmp": True,
    "inline_drop": [],
    "nfqueue": {"enabled": False, "queue_num": 100},
    "honeypot": {"enabled": True, "ports": [2222]},
    "autoblock": {"enabled": False, "ttl_seconds": 3600,
                  "max_entries": 10000, "dry_run": False},
}


def policy(**changes):
    doc = json.loads(json.dumps(BASE_POLICY))
    for key, value in changes.items():
        if isinstance(value, dict) and isinstance(doc.get(key), dict):
            doc[key].update(value)
        else:
            doc[key] = value
    return doc


def build(doc):
    return ar.build_ruleset(ar.validate_policy(doc))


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
        actual_right = match.get("right")
        if isinstance(actual_right, dict) and "set" in actual_right:
            actual_right = actual_right["set"]
        if left == {"protocol": protocol, "field": field} \
                and actual_right == right:
            return True
    return False


def has_verdict(expr, verdict):
    return any(verdict in item for item in expr)


class RulesetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old_autoblock_path = ar.AUTOBLOCK_PATH
        ar.AUTOBLOCK_PATH = str(pathlib.Path(self.tmp.name) / "denylist.json")
        self.addCleanup(setattr, ar, "AUTOBLOCK_PATH", self.old_autoblock_path)

    def test_canonical_autoblock_path(self):
        self.assertEqual(CANONICAL_AUTOBLOCK_PATH,
                         "/run/ravelin/denylist.json")

    def test_ipv4_allow_rules_and_chain_policy_unchanged(self):
        ruleset = build(policy(allow_inbound_udp=[53]))
        exprs = rule_exprs(ruleset)
        chains = {
            command["add"]["chain"]["name"]: command["add"]["chain"]
            for command in ruleset["nftables"]
            if "chain" in command.get("add", {})
        }
        self.assertEqual(chains["input"]["policy"], "drop")
        self.assertEqual(chains["forward"]["policy"], "drop")
        self.assertEqual(chains["output"]["policy"], "accept")
        self.assertTrue(any(
            matches(expr, "ip", "protocol", 1) and has_verdict(expr, "accept")
            for expr in exprs))
        self.assertTrue(any(
            matches(expr, "tcp", "dport", [22, 80, 443])
            and has_verdict(expr, "accept") for expr in exprs))
        self.assertTrue(any(
            matches(expr, "udp", "dport", [53])
            and has_verdict(expr, "accept") for expr in exprs))
        self.assertFalse(any("queue" in item for expr in exprs for item in expr))

    def test_icmpv6_blanket_accept_without_redundant_nd_rule(self):
        ruleset = build(policy())
        exprs = rule_exprs(ruleset)
        self.assertTrue(any(
            matches(expr, "ip6", "nexthdr", 58)
            and has_verdict(expr, "accept") for expr in exprs))
        self.assertNotIn("icmpv6", json.dumps(ruleset))
        for name in ("nd-router-solicit", "nd-router-advert",
                     "nd-neighbor-solicit", "nd-neighbor-advert"):
            self.assertNotIn(name, json.dumps(ruleset))

    def test_disabling_icmp_drops_all_icmp_but_keeps_dhcpv6(self):
        exprs = rule_exprs(build(policy(allow_icmp=False)))
        self.assertFalse(any(
            matches(expr, "ip", "protocol", 1) for expr in exprs))
        self.assertFalse(any(
            matches(expr, "ip6", "nexthdr", 58) for expr in exprs))
        self.assertTrue(any(
            matches(expr, "ip6", "nexthdr", 17)
            and matches(expr, "udp", "dport", [546, 547])
            and has_verdict(expr, "accept") for expr in exprs))

    def test_dhcpv6_is_ipv6_only_control_traffic(self):
        exprs = rule_exprs(build(policy()))
        dhcpv6 = [
            expr for expr in exprs
            if matches(expr, "ip6", "nexthdr", 17)
            and matches(expr, "udp", "dport", [546, 547])
        ]
        self.assertEqual(len(dhcpv6), 1)
        self.assertTrue(has_verdict(dhcpv6[0], "accept"))
        ipv4_on_dhcpv6_ports = [
            expr for expr in exprs
            if matches(expr, "udp", "dport", [546, 547])
            and not matches(expr, "ip6", "nexthdr", 17)
        ]
        self.assertEqual(ipv4_on_dhcpv6_ports, [])

    def test_denylist_drops_both_address_families(self):
        exprs = rule_exprs(build(policy(
            inline_drop=["203.0.113.5", "2001:db8::5"])))
        self.assertTrue(any(
            matches(expr, "ip", "saddr", ["203.0.113.5"])
            and has_verdict(expr, "drop") for expr in exprs))
        self.assertTrue(any(
            matches(expr, "ip6", "saddr", ["2001:db8::5"])
            and has_verdict(expr, "drop") for expr in exprs))

    def test_nfqueue_guard_still_refuses_empty_denylist(self):
        with self.assertRaises(SystemExit) as caught:
            build(policy(nfqueue={"enabled": True}))
        self.assertEqual(caught.exception.code, 1)
        exprs = rule_exprs(build(policy(
            nfqueue={"enabled": True}, inline_drop=["203.0.113.5"])))
        self.assertTrue(any("queue" in item for expr in exprs for item in expr))

    def test_autoblock_entries_become_rules_and_invalid_entries_ignored(self):
        pathlib.Path(ar.AUTOBLOCK_PATH).write_text(json.dumps({
            "ips": ["198.51.100.7", "2001:db8::7", "1.2.3.4; rm -rf /"],
        }))
        ruleset = build(policy(autoblock={"enabled": True}))
        text = json.dumps(ruleset)
        self.assertIn("198.51.100.7", text)
        self.assertIn("2001:db8::7", text)
        self.assertNotIn("rm -rf", text)


if __name__ == "__main__":
    unittest.main()
