#!/usr/bin/env python3

import argparse
import hashlib
import json
import os
import sys

TABLE_FAMILY = "inet"
TABLE_NAME = "ravelin"

DEFAULT_POLICY = "/etc/ravelin/policy.yaml"
DEFAULT_OUTPUT = "/run/ravelin/rules.json"
FINGERPRINT_PATH = "/run/ravelin/.last-applied-fingerprint"
AUTOBLOCK_PATH = "/run/ravelin/denylist.json"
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
    print(NFTABLES_HINT, file=sys.stderr)
    sys.exit(2)

try:
    import yaml
except ImportError:
    print(YAML_HINT, file=sys.stderr)
    sys.exit(2)


def load_policy(path):
    if not os.path.exists(path):
        print(f"error: policy file not found: {path}", file=sys.stderr)
        sys.exit(1)
    try:
        with open(path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except Exception as e:
        print(f"error: failed to parse policy: {e}", file=sys.stderr)
        sys.exit(1)


def load_autoblock():
    if not os.path.exists(AUTOBLOCK_PATH):
        return []
    try:
        with open(AUTOBLOCK_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
            ips = data.get("ips", [])
            return ips[:MAX_AUTOBLOCK_IPS]
    except Exception:
        return []


def validate_policy(policy):
    if policy.get("version") != 1:
        raise ValueError("policy version must be 1")
    if policy.get("default_policy") not in ("drop", "accept"):
        raise ValueError("default_policy must be 'drop' or 'accept'")
    for key in ("allow_inbound_tcp", "allow_inbound_udp"):
        ports = policy.get(key, [])
        if not isinstance(ports, list):
            raise ValueError(f"{key} must be a list")
        for p in ports:
            if not isinstance(p, int) or p < 0 or p > 65535:
                raise ValueError(f"invalid port in {key}: {p}")
    if not isinstance(policy.get("allow_icmp"), bool):
        raise ValueError("allow_icmp must be boolean")
    nfq = policy.get("nfqueue", {})
    if not isinstance(nfq.get("enabled"), bool):
        raise ValueError("nfqueue.enabled must be boolean")
    if not isinstance(nfq.get("queue_num"), int):
        raise ValueError("nfqueue.queue_num must be an integer")


def build_ruleset(policy, autoblock_ips):
    default_policy = policy.get("default_policy", "drop")
    allow_tcp = policy.get("allow_inbound_tcp", [])
    allow_udp = policy.get("allow_inbound_udp", [])
    allow_icmp = policy.get("allow_icmp", True)
    nfq = policy.get("nfqueue", {})

    input_rules = [
        {"ct": {"state": ["established", "related"]}, "accept": None},
        {"iifname": "lo", "accept": None}
    ]

    if allow_icmp:
        input_rules.append({"ip": {"protocol": "icmp"}, "accept": None})
        input_rules.append({"ip6": {"nexthdr": "ipv6-icmp"}, "accept": None})
        input_rules.append({
            "ip6": {"nexthdr": "ipv6-icmp"},
            "icmpv6": {"type": ["nd-router-solicit", "nd-router-advert", "nd-neighbor-solicit", "nd-neighbor-advert"]},
            "accept": None
        })

    if autoblock_ips:
        input_rules.append({"ip": {"saddr": autoblock_ips}, "drop": None})

    if allow_tcp:
        input_rules.append({"tcp": {"dport": allow_tcp}, "accept": None})
    if allow_udp:
        input_rules.append({"udp": {"dport": allow_udp}, "accept": None})
    
    if nfq.get("enabled"):
        qnum = nfq.get("queue_num", 100)
        input_rules.append({"queue": {"num": qnum, "flags": "bypass"}})

    return {
        "nftables": [
            {
                "table": {
                    "family": TABLE_FAMILY,
                    "name": TABLE_NAME,
                    "chains": [
                        {
                            "name": "input",
                            "type": "filter",
                            "hook": "input",
                            "prio": 0,
                            "policy": default_policy,
                            "rules": input_rules
                        },
                        {
                            "name": "forward",
                            "type": "filter",
                            "hook": "forward",
                            "prio": 0,
                            "policy": "drop"
                        },
                        {
                            "name": "output",
                            "type": "filter",
                            "hook": "output",
                            "prio": 0,
                            "policy": "accept"
                        }
                    ]
                }
            }
        ]
    }


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--policy", default=DEFAULT_POLICY)
    parser.add_argument("--output", default=DEFAULT_OUTPUT)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    try:
        policy = load_policy(args.policy)
        validate_policy(policy)
    except Exception as e:
        print(json.dumps({"event": "apply_rules", "status": "validation_error", "reason": str(e)}), file=sys.stderr)
        return 1

    nfq = policy.get("nfqueue", {})
    inline_drop = policy.get("inline_drop", [])
    autoblock_ips = load_autoblock()

    if nfq.get("enabled") and not inline_drop and not autoblock_ips:
        print(json.dumps({
            "event": "apply_rules", 
            "status": "error", 
            "reason": "nfqueue.enabled=true but denylist is empty: refusing to enable queue (would regress default-deny). Set nfqueue.enabled=false or add inline_drop entries."
        }), file=sys.stderr)
        return 1

    target_ruleset = build_ruleset(policy, autoblock_ips)
    target_json = json.dumps(target_ruleset["nftables"][0]["table"], sort_keys=True)
    target_hash = hashlib.sha256(target_json.encode('utf-8')).hexdigest()

    if args.dry_run:
        print(json.dumps(target_ruleset, indent=2))
        return 0

    os.makedirs(os.path.dirname(args.output), mode=0o755, exist_ok=True)

    # CHECK FINGERPRINT FILE
    if os.path.exists(FINGERPRINT_PATH):
        try:
            with open(FINGERPRINT_PATH, "r") as f:
                saved_hash = f.read().strip()
            if saved_hash == target_hash:
                print(json.dumps({"event": "apply_rules", "status": "skipped", "reason": "unchanged"}))
                with open(args.output, "w") as f:
                    json.dump(target_ruleset, f, indent=2)
                return 0
        except Exception:
            pass

    # PREPARE ROLLBACK
    rollback_data = None
    if os.path.exists(args.output):
        try:
            with open(args.output, "r") as f:
                rollback_data = json.load(f)
        except Exception:
            pass

    nft = nftables.Nftables()
    nft.set_json_output(True)
    
    try:
        flush_cmd = {"nftables": [{"flush": {"table": {"family": TABLE_FAMILY, "name": TABLE_NAME}}}]}
        nft.json_cmd(flush_cmd)
        
        rc, output, error = nft.json_cmd(target_ruleset)
        if rc != 0:
            raise Exception(error)
        
        with open(args.output, "w") as f:
            json.dump(target_ruleset, f, indent=2)
            
        with open(FINGERPRINT_PATH, "w") as f:
            f.write(target_hash)
            
        print(json.dumps({
            "event": "apply_rules", 
            "status": "ok", 
            "table": TABLE_NAME, 
            "ports_tcp": policy.get("allow_inbound_tcp", []), 
            "ports_udp": policy.get("allow_inbound_udp", []), 
            "nfqueue": nfq.get("enabled", False)
        }))
        return 0
    except Exception as e:
        print(json.dumps({"event": "apply_rules", "status": "error", "reason": str(e)}), file=sys.stderr)
        if rollback_data:
            try:
                flush_cmd = {"nftables": [{"flush": {"table": {"family": TABLE_FAMILY, "name": TABLE_NAME}}}]}
                nft.json_cmd(flush_cmd)
                nft.json_cmd(rollback_data)
                print(json.dumps({"event": "rollback", "status": "ok"}), file=sys.stderr)
            except Exception as re:
                print(json.dumps({"event": "rollback", "status": "error", "reason": str(re)}), file=sys.stderr)
        return 3

if __name__ == "__main__":
    sys.exit(main())
