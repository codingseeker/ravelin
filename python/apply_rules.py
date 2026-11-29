#!/usr/bin/env python3

import argparse
import hashlib
import ipaddress
import json
import os
import subprocess
import sys

TABLE_FAMILY = "inet"
TABLE_NAME = "ravelin"

DEFAULT_POLICY = "/etc/ravelin/policy.yaml"
DEFAULT_OUTPUT = "/run/ravelin/rules.json"
FINGERPRINT_PATH = "/run/ravelin/.last-applied-fingerprint"
AUTOBLOCK_PATH = "/run/ravelin/autoblock.json"
MAX_AUTOBLOCK_IPS = 500

NFTABLES_HINT = (
    "The 'nftables' Python module is required but was not found.\n"
    "Install it from your distribution (never with pip):\n"
    "\n"
    "  Fedora:        sudo dnf install python3-nftables\n"
    "  Debian/Ubuntu: sudo apt install python3-nftables\n"
    "  Arch:          sudo pacman -S python-nftables\n"
)

YAML_HINT = (
    "The 'yaml' (PyYAML) Python module is required but was not found.\n"
    "Install it from your distribution (never with pip):\n"
    "\n"
    "  Fedora:        sudo dnf install python3-pyyaml\n"
    "  Debian/Ubuntu: sudo apt install python3-yaml\n"
    "  Arch:          sudo pacman -S python-yaml\n"
)

try:
    import nftables
except ImportError:
    nftables = None

try:
    import yaml
except ImportError:
    yaml = None


class ValidationError(Exception):
    pass


def log_json(payload):
    sys.stderr.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stderr.flush()


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def validate_int_list(value, name):
    if not isinstance(value, list):
        raise ValidationError(f"{name} must be a list of integers")
    for index, item in enumerate(value):
        if not is_int(item):
            raise ValidationError(f"{name}[{index}] must be an integer")
        if item < 0 or item > 65535:
            raise ValidationError(
                f"{name}[{index}] must be between 0 and 65535")
    return value


def validate_policy(doc):
    if not isinstance(doc, dict):
        raise ValidationError("policy must be a YAML mapping")

    version = doc.get("version")
    if not is_int(version) or version != 1:
        raise ValidationError("version must be 1")

    default_policy = doc.get("default_policy")
    if default_policy not in ("drop", "accept"):
        raise ValidationError('default_policy must be "drop" or "accept"')

    validate_int_list(doc.get("allow_inbound_tcp"), "allow_inbound_tcp")
    validate_int_list(doc.get("allow_inbound_udp"), "allow_inbound_udp")

    if not isinstance(doc.get("allow_icmp"), bool):
        raise ValidationError("allow_icmp must be a boolean")

    inline_drop = doc.get("inline_drop", [])
    if not isinstance(inline_drop, list):
        raise ValidationError("inline_drop must be a list of IP addresses")
    for index, item in enumerate(inline_drop):
        if not isinstance(item, str):
            raise ValidationError(f"inline_drop[{index}] must be a string")
        try:
            ipaddress.ip_address(item)
        except ValueError:
            raise ValidationError(
                f"inline_drop[{index}] must be a valid IP address")
    doc["inline_drop"] = inline_drop

    nfqueue = doc.get("nfqueue")
    if not isinstance(nfqueue, dict):
        raise ValidationError("nfqueue must be a mapping")
    if not isinstance(nfqueue.get("enabled"), bool):
        raise ValidationError("nfqueue.enabled must be a boolean")
    queue_num = nfqueue.get("queue_num")
    if not is_int(queue_num) or not (0 <= queue_num <= 65535):
        raise ValidationError(
            "nfqueue.queue_num must be an integer between 0 and 65535")

    honeypot = doc.get("honeypot")
    if not isinstance(honeypot, dict):
        raise ValidationError("honeypot must be a mapping")
    if not isinstance(honeypot.get("enabled"), bool):
        raise ValidationError("honeypot.enabled must be a boolean")
    validate_int_list(honeypot.get("ports"), "honeypot.ports")

    autoblock = doc.get("autoblock")
    if autoblock is None:
        autoblock = {}
    if not isinstance(autoblock, dict):
        raise ValidationError("autoblock must be a mapping")
    if not isinstance(autoblock.get("enabled", False), bool):
        raise ValidationError("autoblock.enabled must be a boolean")
    ttl = autoblock.get("ttl_seconds", 3600)
    if not is_int(ttl) or ttl <= 0:
        raise ValidationError(
            "autoblock.ttl_seconds must be a positive integer")
    max_entries = autoblock.get("max_entries", 10000)
    if not is_int(max_entries) or max_entries <= 0:
        raise ValidationError(
            "autoblock.max_entries must be a positive integer")
    if not isinstance(autoblock.get("dry_run", False), bool):
        raise ValidationError("autoblock.dry_run must be a boolean")
    autoblock.setdefault("enabled", False)
    autoblock.setdefault("ttl_seconds", 3600)
    autoblock.setdefault("max_entries", 10000)
    autoblock.setdefault("dry_run", False)
    doc["autoblock"] = autoblock

    return doc


def load_policy(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            doc = yaml.safe_load(handle)
    except OSError as exc:
        raise ValidationError(f"cannot read policy {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ValidationError(f"invalid YAML in {path}: {exc}") from exc
    return validate_policy(doc)


def _add_rule(chain, expr):
    return {
        "add": {
            "rule": {
                "family": TABLE_FAMILY,
                "table": TABLE_NAME,
                "chain": chain,
                "expr": expr,
            }
        }
    }


def load_autoblock(path=None):
    if path is None:
        path = AUTOBLOCK_PATH
    try:
        with open(path, "r", encoding="utf-8") as handle:
            doc = json.load(handle)
    except (OSError, ValueError):
        return []
    if not isinstance(doc, dict):
        return []
    ips = doc.get("ips")
    if not isinstance(ips, list):
        return []
    result = []
    seen = set()
    for item in ips:
        if not isinstance(item, str) or item in seen:
            continue
        try:
            ipaddress.ip_address(item)
        except ValueError:
            continue
        seen.add(item)
        result.append(item)
    return result


def build_ruleset(policy):
    default_policy = policy["default_policy"]
    tcp_ports = sorted(policy["allow_inbound_tcp"])
    udp_ports = sorted(policy["allow_inbound_udp"])
    allow_icmp = policy["allow_icmp"]
    nfqueue = policy["nfqueue"]

    denylist = []
    seen = set()
    for item in policy.get("inline_drop", []):
        if item not in seen:
            seen.add(item)
            denylist.append(item)
    if policy.get("autoblock", {}).get("enabled", False):
        autoblock_ips = load_autoblock()
        if len(autoblock_ips) > MAX_AUTOBLOCK_IPS:
            print(
                "apply_rules: autoblock list capped at "
                f"{MAX_AUTOBLOCK_IPS} entries",
                file=sys.stderr,
            )
            autoblock_ips = autoblock_ips[:MAX_AUTOBLOCK_IPS]
        for item in autoblock_ips:
            if item not in seen:
                seen.add(item)
                denylist.append(item)
    denylist.sort()

    if nfqueue["enabled"] and not denylist:
        sys.stderr.write(
            "nfqueue.enabled=true but denylist is empty: refusing to enable "
            "queue (this would regress default-deny to default-allow). Add at "
            "least one inline_drop entry, or set nfqueue.enabled=false.\n")
        sys.exit(1)

    commands = [
        {"add": {"table": {"family": TABLE_FAMILY, "name": TABLE_NAME}}},
        {"add": {"chain": {
            "family": TABLE_FAMILY, "table": TABLE_NAME, "name": "input",
            "type": "filter", "hook": "input", "prio": 0,
            "policy": default_policy,
        }}},
        {"add": {"chain": {
            "family": TABLE_FAMILY, "table": TABLE_NAME, "name": "forward",
            "type": "filter", "hook": "forward", "prio": 0,
            "policy": "drop",
        }}},
        {"add": {"chain": {
            "family": TABLE_FAMILY, "table": TABLE_NAME, "name": "output",
            "type": "filter", "hook": "output", "prio": 0,
            "policy": "accept",
        }}},
    ]

    commands.append(_add_rule("input", [
        {"match": {
            "op": "in",
            "left": {"ct": {"key": "state"}},
            "right": {"set": ["established", "related"]},
        }},
        {"accept": None},
    ]))

    commands.append(_add_rule("input", [
        {"match": {
            "op": "==",
            "left": {"meta": {"key": "iifname"}},
            "right": "lo",
        }},
        {"accept": None},
    ]))

    if allow_icmp:
        commands.append(_add_rule("input", [
            {"match": {
                "op": "==",
                "left": {"payload": {"protocol": "ip", "field": "protocol"}},
                "right": 1,
            }},
            {"accept": None},
        ]))
        commands.append(_add_rule("input", [
            {"match": {
                "op": "==",
                "left": {"payload": {"protocol": "ip6", "field": "nexthdr"}},
                "right": 58,
            }},
            {"accept": None},
        ]))
        commands.append(_add_rule("input", [
            {"match": {
                "op": "==",
                "left": {"payload": {"protocol": "ip6", "field": "nexthdr"}},
                "right": 58,
            }},
            {"match": {
                "op": "in",
                "left": {"payload": {"protocol": "icmpv6", "field": "type"}},
                "right": {"set": [
                    "nd-router-solicit",
                    "nd-router-advert",
                    "nd-neighbor-solicit",
                    "nd-neighbor-advert",
                ]},
            }},
            {"accept": None},
        ]))

    ipv4_drop = [
        item for item in denylist
        if ipaddress.ip_address(item).version == 4
    ]
    ipv6_drop = [
        item for item in denylist
        if ipaddress.ip_address(item).version == 6
    ]
    if ipv4_drop:
        commands.append(_add_rule("input", [
            {"match": {
                "op": "in",
                "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                "right": {"set": ipv4_drop},
            }},
            {"drop": None},
        ]))
    if ipv6_drop:
        commands.append(_add_rule("input", [
            {"match": {
                "op": "in",
                "left": {"payload": {"protocol": "ip6", "field": "saddr"}},
                "right": {"set": ipv6_drop},
            }},
            {"drop": None},
        ]))

    if tcp_ports:
        commands.append(_add_rule("input", [
            {"match": {
                "op": "in",
                "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                "right": {"set": tcp_ports},
            }},
            {"accept": None},
        ]))

    if udp_ports:
        commands.append(_add_rule("input", [
            {"match": {
                "op": "in",
                "left": {"payload": {"protocol": "udp", "field": "dport"}},
                "right": {"set": udp_ports},
            }},
            {"accept": None},
        ]))

    if nfqueue["enabled"]:
        commands.append(_add_rule("input", [
            {"queue": {"num": nfqueue["queue_num"], "flags": "bypass"}},
        ]))

    return {"nftables": commands}


def _normalise_result(result):
    if isinstance(result, tuple):
        rc = result[0]
        error = result[2] if len(result) > 2 else ""
        return rc, error or ""
    if isinstance(result, int):
        return result, ""
    return 0, ""


def nft_cmd(nft, command):
    return _normalise_result(nft.cmd(command))


def apply_ruleset(nft, ruleset):
    if hasattr(nft, "set"):
        result = nft.set(ruleset)
    else:
        result = nft.json_cmd(ruleset)
    rc, error = _normalise_result(result)
    if rc != 0:
        raise RuntimeError(error.strip() or f"libnftables returned {rc}")


def table_exists(nft):
    rc, error = nft_cmd(nft, f"list table {TABLE_FAMILY} {TABLE_NAME}")
    if rc == 0:
        return True
    if "no such file or directory" in error.lower():
        return False
    raise RuntimeError(
        error.strip() or f"failed to query table {TABLE_FAMILY} {TABLE_NAME}")


def flush_table(nft):
    rc, error = nft_cmd(nft, f"flush table {TABLE_FAMILY} {TABLE_NAME}")
    if rc != 0:
        raise RuntimeError(
            error.strip()
            or f"failed to flush table {TABLE_FAMILY} {TABLE_NAME}")


def restore_ruleset(nft, ruleset):
    if table_exists(nft):
        flush_table(nft)
    apply_ruleset(nft, ruleset)


def target_fingerprint(policy, ruleset):
    target = {"policy": policy, "ruleset": ruleset}
    encoded = json.dumps(
        target, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def kernel_table_present():
    try:
        result = subprocess.run(
            ["nft", "list", "table", TABLE_FAMILY, TABLE_NAME],
            capture_output=True,
            timeout=5,
        )
    except Exception:
        return False
    return result.returncode == 0


def read_fingerprint(path):
    try:
        with open(path, "rb") as handle:
            return handle.read().decode("ascii", "ignore").strip()
    except OSError:
        return None


def write_fingerprint(path, fingerprint):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o755, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(fingerprint)


def serialize_ruleset(ruleset):
    return json.dumps(ruleset, indent=2, sort_keys=True) + "\n"


def load_rollback(path):
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as handle:
            doc = json.load(handle)
    except (OSError, ValueError) as exc:
        print(
            f"apply_rules: ignoring unreadable rollback file {path}: {exc}",
            file=sys.stderr,
        )
        return None
    if not isinstance(doc, dict) or "nftables" not in doc:
        print(
            f"apply_rules: ignoring rollback file {path}: "
            "missing 'nftables' key",
            file=sys.stderr,
        )
        return None
    return doc


def write_output(path, ruleset):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o755, exist_ok=True)
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write(serialize_ruleset(ruleset))
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Apply a ravelin policy to nftables (table inet ravelin).")
    parser.add_argument(
        "--policy",
        default=DEFAULT_POLICY,
        help=f"policy YAML path (default: {DEFAULT_POLICY})",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print the generated ruleset JSON and exit without touching "
             "the kernel",
    )
    parser.add_argument(
        "--output",
        default=DEFAULT_OUTPUT,
        help=f"applied rules JSON path (default: {DEFAULT_OUTPUT})",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)

    if nftables is None:
        sys.stderr.write(NFTABLES_HINT)
        return 2
    if yaml is None:
        sys.stderr.write(YAML_HINT)
        return 2

    try:
        policy = load_policy(args.policy)
    except ValidationError as exc:
        log_json({
            "event": "apply_rules",
            "status": "validation_error",
            "reason": str(exc),
        })
        return 1

    ruleset = build_ruleset(policy)
    fingerprint = target_fingerprint(policy, ruleset)
    ports_tcp = sorted(policy["allow_inbound_tcp"])
    ports_udp = sorted(policy["allow_inbound_udp"])
    nfqueue_enabled = policy["nfqueue"]["enabled"]

    if args.dry_run:
        print(json.dumps(ruleset, indent=2))
        log_json({
            "event": "apply_rules",
            "status": "ok",
            "table": TABLE_NAME,
            "ports_tcp": ports_tcp,
            "ports_udp": ports_udp,
            "nfqueue": nfqueue_enabled,
            "dry_run": True,
            "fingerprint": fingerprint,
            "fingerprint_hex": fingerprint,
        })
        return 0

    not_dry_run = not args.dry_run
    kernel_present = kernel_table_present()
    fingerprint_match = read_fingerprint(FINGERPRINT_PATH) == fingerprint
    skip_eval = {
        "kernel": kernel_present,
        "fingerprint": fingerprint_match,
        "not_dry_run": not_dry_run,
    }

    if kernel_present and fingerprint_match and not_dry_run:
        log_json({
            "event": "apply_rules",
            "status": "skipped",
            "reason": "unchanged",
            "table": TABLE_NAME,
        })
        return 0

    parent = os.path.dirname(os.path.abspath(args.output))
    try:
        os.makedirs(parent, mode=0o755, exist_ok=True)
    except OSError as exc:
        reason = f"cannot create output directory {parent}: {exc}"
        print(f"apply_rules: {reason}", file=sys.stderr)
        log_json({
            "event": "apply_rules",
            "status": "apply_error",
            "reason": reason,
            "rolled_back": False,
        })
        return 3

    rollback = load_rollback(args.output)

    try:
        nft = nftables.Nftables()
    except Exception as exc:
        sys.stderr.write(NFTABLES_HINT)
        print(f"apply_rules: cannot initialise libnftables: {exc}",
              file=sys.stderr)
        return 2

    try:
        if table_exists(nft):
            flush_table(nft)
        apply_ruleset(nft, ruleset)
    except Exception as exc:
        reason = str(exc) or exc.__class__.__name__
        rolled_back = False
        if rollback is not None:
            try:
                restore_ruleset(nft, rollback)
                rolled_back = True
                print(
                    f"apply_rules: apply failed ({reason}); re-applied "
                    f"previous ruleset from {args.output}",
                    file=sys.stderr,
                )
            except Exception as rollback_exc:
                print(
                    f"apply_rules: apply failed ({reason}); rollback also "
                    f"failed: {rollback_exc}",
                    file=sys.stderr,
                )
        else:
            print(
                f"apply_rules: apply failed ({reason}); no previous "
                "ruleset to roll back to",
                file=sys.stderr,
            )
        log_json({
            "event": "apply_rules",
            "status": "apply_error",
            "reason": reason,
            "rolled_back": rolled_back,
        })
        return 3

    try:
        write_output(args.output, ruleset)
    except OSError as exc:
        reason = f"cannot write {args.output}: {exc}"
        print(f"apply_rules: {reason}", file=sys.stderr)
        log_json({
            "event": "apply_rules",
            "status": "apply_error",
            "reason": reason,
            "rolled_back": False,
        })
        return 3

    try:
        write_fingerprint(FINGERPRINT_PATH, fingerprint)
    except OSError as exc:
        reason = f"cannot write {FINGERPRINT_PATH}: {exc}"
        print(f"apply_rules: {reason}", file=sys.stderr)
        log_json({
            "event": "apply_rules",
            "status": "apply_error",
            "reason": reason,
            "rolled_back": False,
        })
        return 3

    log_json({
        "event": "apply_rules",
        "status": "ok",
        "reason": "applied",
        "skip_eval": skip_eval,
        "table": TABLE_NAME,
        "ports_tcp": ports_tcp,
        "ports_udp": ports_udp,
        "nfqueue": nfqueue_enabled,
        "dry_run": False,
        "fingerprint": fingerprint,
        "fingerprint_hex": fingerprint,
    })
    return 0


if __name__ == "__main__":
    sys.exit(main())
