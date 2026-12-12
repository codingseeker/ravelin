import ipaddress
import json
import subprocess
from dataclasses import dataclass, field

from .errors import NftError
from .util import canonical_ip_network

TABLE_FAMILY = "inet"
TABLE_NAME = "ravelin"
DENYLIST_V4_SET = "denylist_v4"
DENYLIST_V6_SET = "denylist_v6"
VOLATILE_FIELDS = {"handle", "packets", "bytes", "counter"}
CHAIN_FIELDS = {"family", "table", "name", "type", "hook", "prio", "policy"}
RULE_FIELDS = {"family", "table", "chain", "expr"}
SET_FIELDS = {"family", "table", "name", "type", "elem"}
PROTOCOL_NAMES = {
    "icmp": 1,
    "tcp": 6,
    "udp": 17,
    "gre": 47,
    "esp": 50,
    "ah": 51,
    "ipv6-icmp": 58,
    "sctp": 132,
    "mh": 135,
}


@dataclass
class Snapshot:
    present: bool
    chains: list
    rules: list
    raw: dict
    sets: list = field(default_factory=list)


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


def _match(left, right):
    return {"match": {"op": "==", "left": left, "right": right}}


def _payload(protocol, field):
    return {"payload": {"protocol": protocol, "field": field}}


def _network_expr(value):
    network = canonical_ip_network(value)
    if network.prefixlen == network.max_prefixlen:
        return str(network.network_address)
    return {
        "prefix": {
            "addr": str(network.network_address),
            "len": network.prefixlen,
        }
    }


def _address_drop(protocol, networks):
    return _add_rule("input", [
        _match(_payload(protocol, "saddr"),
               {"set": sorted(
                   (_network_expr(value) for value in networks),
                   key=lambda item: json.dumps(item, sort_keys=True))}),
        {"drop": None},
    ])


def _named_set(name, addr_type, elems):
    obj = {
        "family": TABLE_FAMILY,
        "table": TABLE_NAME,
        "name": name,
        "type": addr_type,
    }
    if elems:
        obj["elem"] = sorted(
            (_network_expr(value) for value in elems),
            key=lambda item: json.dumps(item, sort_keys=True),
        )
    return {"add": {"set": obj}}


def _named_set_drop(protocol, set_name):
    return _add_rule("input", [
        _match(_payload(protocol, "saddr"), f"@{set_name}"),
        {"drop": None},
    ])


def _port_accept(protocol, ports):
    return _add_rule("input", [
        _match(_payload(protocol, "dport"), {"set": sorted(ports)}),
        {"accept": None},
    ])


def _admin_port_accept(chain, ip_proto, cidrs, l4_proto, ports):
    return _add_rule(chain, [
        _match(_payload(ip_proto, "saddr"),
               {"set": sorted(
                   (_network_expr(value) for value in cidrs),
                   key=lambda item: json.dumps(item, sort_keys=True))}),
        _match(_payload(l4_proto, "dport"), {"set": sorted(ports)}),
        {"accept": None},
    ])


def _append_admin_port_rules(commands, chain, ipv4_admin, ipv6_admin, tcp_ports, udp_ports):
    if ipv4_admin and tcp_ports:
        commands.append(_admin_port_accept(chain, "ip", ipv4_admin, "tcp", tcp_ports))
    if ipv6_admin and tcp_ports:
        commands.append(_admin_port_accept(chain, "ip6", ipv6_admin, "tcp", tcp_ports))
    if ipv4_admin and udp_ports:
        commands.append(_admin_port_accept(chain, "ip", ipv4_admin, "udp", udp_ports))
    if ipv6_admin and udp_ports:
        commands.append(_admin_port_accept(chain, "ip6", ipv6_admin, "udp", udp_ports))


def _split_networks(values):
    ipv4 = []
    ipv6 = []
    for value in values:
        network = canonical_ip_network(value)
        text = str(network)
        if network.version == 4:
            ipv4.append(text)
        else:
            ipv6.append(text)
    return sorted(set(ipv4)), sorted(set(ipv6))


def honeypot_allow_ports(policy):
    ports = set(policy.allow_inbound_tcp)
    if policy.honeypot.enabled and policy.honeypot.open_firewall:
        ports.update(policy.honeypot.ports)
    return sorted(ports)


def build_ruleset(policy, denylist=None):
    denylist = list(denylist or [])
    ipv4_inline, ipv6_inline = _split_networks(list(policy.inline_drop))
    ipv4_deny, ipv6_deny = _split_networks(denylist)
    ipv4_admin, ipv6_admin = _split_networks(list(getattr(policy, "admin_allow_cidrs", ())))
    protected = getattr(policy, "protected_ports", None)
    protected_tcp = list(protected.tcp) if protected else []
    protected_udp = list(protected.udp) if protected else []

    commands = [
        {"add": {"table": {"family": TABLE_FAMILY, "name": TABLE_NAME}}},
        _named_set(DENYLIST_V4_SET, "ipv4_addr", ipv4_deny),
        _named_set(DENYLIST_V6_SET, "ipv6_addr", ipv6_deny),
        {"add": {"chain": {
            "family": TABLE_FAMILY,
            "table": TABLE_NAME,
            "name": "inspect",
            "type": "filter",
            "hook": "input",
            "prio": -10,
            "policy": "accept",
        }}},
        {"add": {"chain": {
            "family": TABLE_FAMILY,
            "table": TABLE_NAME,
            "name": "input",
            "type": "filter",
            "hook": "input",
            "prio": 0,
            "policy": policy.default_policy,
        }}},
        {"add": {"chain": {
            "family": TABLE_FAMILY,
            "table": TABLE_NAME,
            "name": "forward",
            "type": "filter",
            "hook": "forward",
            "prio": 0,
            "policy": "drop",
        }}},
        {"add": {"chain": {
            "family": TABLE_FAMILY,
            "table": TABLE_NAME,
            "name": "output",
            "type": "filter",
            "hook": "output",
            "prio": 0,
            "policy": "accept",
        }}},
    ]

    if policy.engine.enabled:
        _append_admin_port_rules(
            commands, "inspect", ipv4_admin, ipv6_admin,
            protected_tcp, protected_udp,
        )
        commands.append(_add_rule("inspect", [
            {"queue": {
                "num": policy.engine.queue_num,
                "flags": "bypass",
            }},
        ]))

    _append_admin_port_rules(
        commands, "input", ipv4_admin, ipv6_admin,
        protected_tcp, protected_udp,
    )

    if ipv4_inline:
        commands.append(_address_drop("ip", ipv4_inline))
    if ipv6_inline:
        commands.append(_address_drop("ip6", ipv6_inline))
    commands.append(_named_set_drop("ip", DENYLIST_V4_SET))
    commands.append(_named_set_drop("ip6", DENYLIST_V6_SET))

    commands.append(_add_rule("input", [
        _match({"ct": {"key": "state"}}, {"set": ["established", "related"]}),
        {"accept": None},
    ]))
    commands.append(_add_rule("input", [
        _match({"meta": {"key": "iifname"}}, "lo"),
        {"accept": None},
    ]))

    if policy.allow_icmp:
        commands.append(_add_rule("input", [
            _match(_payload("ip", "protocol"), 1),
            {"accept": None},
        ]))
        commands.append(_add_rule("input", [
            _match(_payload("ip6", "nexthdr"), 58),
            {"accept": None},
        ]))

    if policy.allow_dhcpv6:
        commands.append(_add_rule("input", [
            _match(_payload("ip6", "nexthdr"), 17),
            _match(_payload("udp", "dport"), {"set": [546, 547]}),
            {"accept": None},
        ]))

    tcp_ports = honeypot_allow_ports(policy)
    if tcp_ports:
        commands.append(_port_accept("tcp", tcp_ports))
    if policy.allow_inbound_udp:
        commands.append(_port_accept("udp", policy.allow_inbound_udp))

    return {"nftables": commands}


def panic_ruleset(protected_tcp=None, protected_udp=None, admin_allow_cidrs=None):
    commands = [
        {"add": {"table": {"family": TABLE_FAMILY, "name": TABLE_NAME}}},
        {"add": {"chain": {
            "family": TABLE_FAMILY, "table": TABLE_NAME, "name": "inspect",
            "type": "filter", "hook": "input", "prio": -10,
            "policy": "accept",
        }}},
        {"add": {"chain": {
            "family": TABLE_FAMILY, "table": TABLE_NAME, "name": "input",
            "type": "filter", "hook": "input", "prio": 0,
            "policy": "drop",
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
    if admin_allow_cidrs and (protected_tcp or protected_udp):
        ipv4_admin, ipv6_admin = _split_networks(list(admin_allow_cidrs))
        _append_admin_port_rules(
            commands, "input", ipv4_admin, ipv6_admin,
            list(protected_tcp or ()), list(protected_udp or ()),
        )
    commands.extend([
        _add_rule("input", [
            _match({"ct": {"key": "state"}},
                   {"set": ["established", "related"]}),
            {"accept": None},
        ]),
        _add_rule("input", [
            _match({"meta": {"key": "iifname"}}, "lo"),
            {"accept": None},
        ]),
        _add_rule("input", [
            _match(_payload("ip6", "nexthdr"), 58),
            {"accept": None},
        ]),
        _add_rule("input", [
            _match(_payload("ip6", "nexthdr"), 17),
            _match(_payload("udp", "dport"), {"set": [546, 547]}),
            {"accept": None},
        ]),
        _add_rule("input", [
            _match(_payload("udp", "dport"), {"set": [68]}),
            {"accept": None},
        ]),
    ])
    if not admin_allow_cidrs:
        if protected_tcp:
            commands.append(_port_accept("tcp", list(protected_tcp)))
        if protected_udp:
            commands.append(_port_accept("udp", list(protected_udp)))
    return {"nftables": commands}


def _strip_volatile(value):
    if isinstance(value, dict):
        return {
            k: _strip_volatile(v)
            for k, v in value.items()
            if k not in VOLATILE_FIELDS
        }
    if isinstance(value, list):
        return [_strip_volatile(item) for item in value]
    return value


def snapshot_to_ruleset(doc):
    """Convert `nft -j list table` output into an `add` ruleset batch for rollback."""
    commands = []
    for item in doc.get("nftables", []):
        if not isinstance(item, dict) or "metainfo" in item:
            continue
        for key in ("table", "set", "chain", "rule"):
            if key in item:
                commands.append({"add": {key: _strip_volatile(item[key])}})
                break
    return {"nftables": commands}


def _canonical_string(value):
    try:
        return str(ipaddress.ip_address(value))
    except (TypeError, ValueError):
        return value


def _prefix_string(value):
    if isinstance(value, dict) and set(value) == {"prefix"}:
        prefix = value["prefix"]
        if isinstance(prefix, dict) and "addr" in prefix and "len" in prefix:
            try:
                network = ipaddress.ip_network(
                    f"{prefix['addr']}/{prefix['len']}", strict=False)
            except (TypeError, ValueError):
                return None
            return str(network)
    return None


def _normalise_protocol(value):
    if isinstance(value, str):
        return PROTOCOL_NAMES.get(value, value)
    if isinstance(value, dict) and set(value) == {"set"}:
        return {"set": [_normalise_protocol(item) for item in value["set"]]}
    return value


def _normalise_match(match):
    left = match.get("left")
    if not isinstance(left, dict):
        return
    ct = left.get("ct")
    if isinstance(ct, dict) and ct.get("key") == "state":
        if match.get("op") == "in":
            match["op"] = "=="
        right = match.get("right")
        if isinstance(right, list):
            items = sorted(set(str(item) for item in right))
            match["right"] = items[0] if len(items) == 1 else {"set": items}
        return
    payload = left.get("payload")
    if not isinstance(payload, dict):
        return
    if payload.get("field") in ("protocol", "nexthdr"):
        match["right"] = _normalise_protocol(match.get("right"))


def _normalise_queue(queue):
    flags = queue.get("flags")
    if isinstance(flags, str):
        items = [item.strip() for item in flags.split(",") if item.strip()]
    elif isinstance(flags, list):
        items = [str(item) for item in flags]
    else:
        return
    queue["flags"] = ",".join(sorted(set(items)))


def _canonical(value):
    if isinstance(value, dict):
        prefix = _prefix_string(value)
        if prefix is not None:
            return prefix
        if set(value) == {"set"}:
            items = [_canonical(item) for item in value["set"]]
            items.sort(key=lambda item: json.dumps(item, sort_keys=True))
            if len(items) == 1:
                return items[0]
            return {"set": items}
        result = {}
        for key in sorted(value):
            if key in VOLATILE_FIELDS:
                continue
            result[key] = _canonical(value[key])
        match = result.get("match")
        if isinstance(match, dict):
            _normalise_match(match)
        queue = result.get("queue")
        if isinstance(queue, dict):
            _normalise_queue(queue)
        return result
    if isinstance(value, list):
        return [_canonical(item) for item in value]
    if isinstance(value, str):
        return _canonical_string(value)
    return value


def _sort_key(value):
    return json.dumps(value, sort_keys=True, default=str)


def _canonical_named_set(named_set):
    clean = {key: named_set[key] for key in SET_FIELDS if key in named_set}
    elems = clean.get("elem")
    if elems is None:
        normalized = []
    elif isinstance(elems, list):
        normalized = list(elems)
    else:
        normalized = [elems]
    normalized.sort(key=_sort_key)
    clean["elem"] = normalized
    return clean


def target_state(ruleset):
    chains = []
    rules = []
    sets = []
    for command in ruleset.get("nftables", []):
        add = command.get("add")
        if not isinstance(add, dict):
            continue
        chain = add.get("chain")
        if isinstance(chain, dict):
            chains.append(_canonical(chain))
            continue
        rule = add.get("rule")
        if isinstance(rule, dict):
            rules.append(_canonical(rule))
            continue
        named_set = add.get("set")
        if isinstance(named_set, dict):
            sets.append(_canonical(named_set))
    return _state(chains, rules, sets)


def _state(chains, rules, sets=None):
    clean_chains = []
    for chain in chains:
        clean_chains.append({
            key: chain[key] for key in CHAIN_FIELDS if key in chain
        })
    clean_rules = []
    for rule in rules:
        clean_rules.append({
            key: rule[key] for key in RULE_FIELDS if key in rule
        })
    clean_sets = [_canonical_named_set(item) for item in (sets or [])]
    clean_chains.sort(key=lambda item: _sort_key(
        {"family": item.get("family"), "name": item.get("name")}))
    clean_rules.sort(key=lambda item: item.get("chain") or "")
    clean_sets.sort(key=lambda item: _sort_key(
        {"family": item.get("family"), "name": item.get("name")}))
    return {"chains": clean_chains, "rules": clean_rules, "sets": clean_sets}


def structural_state(state):
    """Return chains, rules, and set declarations without set elements."""
    stripped_sets = []
    for item in state.get("sets", []):
        stripped_sets.append({
            key: item[key] for key in ("family", "table", "name", "type")
            if key in item
        })
    return {
        "chains": state.get("chains", []),
        "rules": state.get("rules", []),
        "sets": stripped_sets,
    }


def denylist_set_delta(current_state, target):
    """Compute per-set add/delete element lists for denylist sets."""
    current_by_name = {
        item.get("name"): item.get("elem", [])
        for item in current_state.get("sets", [])
    }
    target_by_name = {
        item.get("name"): item.get("elem", [])
        for item in target.get("sets", [])
    }
    delta = {}
    for set_name in (DENYLIST_V4_SET, DENYLIST_V6_SET):
        cur_map = {_sort_key(item): item for item in current_by_name.get(set_name, [])}
        tgt_map = {_sort_key(item): item for item in target_by_name.get(set_name, [])}
        to_add = [tgt_map[k] for k in sorted(set(tgt_map) - set(cur_map))]
        to_del = [cur_map[k] for k in sorted(set(cur_map) - set(tgt_map))]
        if to_add or to_del:
            delta[set_name] = {"add": to_add, "delete": to_del}
    return delta


def snapshot_from_json(doc):
    chains = []
    rules = []
    sets = []
    for item in doc.get("nftables", []):
        chain = item.get("chain")
        if isinstance(chain, dict):
            chains.append(_canonical(chain))
            continue
        rule = item.get("rule")
        if isinstance(rule, dict):
            rules.append(_canonical(rule))
            continue
        named_set = item.get("set")
        if isinstance(named_set, dict):
            sets.append(_canonical(named_set))
    state = _state(chains, rules, sets)
    return Snapshot(True, state["chains"], state["rules"], doc, sets=state["sets"])


def list_table(nft_path, family=TABLE_FAMILY, table=TABLE_NAME, timeout=5):
    try:
        proc = subprocess.run(
            [nft_path, "-j", "list", "table", family, table],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise NftError(f"cannot run {nft_path}: {exc}") from exc
    if proc.returncode != 0:
        message = (proc.stderr or proc.stdout or "").strip()
        lowered = message.lower()
        if ("no such file or directory" in lowered
                or "does not exist" in lowered
                or "not found" in lowered):
            return Snapshot(False, [], [], {})
        raise NftError(message or f"nft exited with status {proc.returncode}")
    if not proc.stdout.strip():
        raise NftError("nft returned no JSON output")
    try:
        doc = json.loads(proc.stdout)
    except ValueError as exc:
        raise NftError(f"nft returned invalid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise NftError("nft JSON root is not an object")
    return snapshot_from_json(doc)


def _run_nft_batch(nft_path, commands, timeout=15):
    payload = json.dumps({"nftables": commands}, separators=(",", ":"))
    try:
        proc = subprocess.run(
            [nft_path, "-j", "-f", "-"],
            input=payload,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise NftError(f"cannot run {nft_path}: {exc}") from exc
    if proc.returncode != 0:
        reason = (proc.stderr or proc.stdout or "").strip()
        raise NftError(reason or f"nft exited with status {proc.returncode}")


def apply_batch(nft_path, ruleset, table_present, timeout=15):
    commands = list(ruleset.get("nftables", []))
    if table_present:
        commands.insert(0, {
            "delete": {"table": {
                "family": TABLE_FAMILY,
                "name": TABLE_NAME,
            }}
        })
    _run_nft_batch(nft_path, commands, timeout=timeout)


def apply_set_delta(nft_path, delta, timeout=15):
    """Apply incremental element additions/removals without flushing the table."""
    commands = []
    for set_name in sorted(delta):
        changes = delta[set_name]
        to_delete = changes.get("delete") or []
        to_add = changes.get("add") or []
        if to_delete:
            commands.append({
                "delete": {"element": {
                    "family": TABLE_FAMILY,
                    "table": TABLE_NAME,
                    "name": set_name,
                    "elem": to_delete,
                }}
            })
        if to_add:
            commands.append({
                "add": {"element": {
                    "family": TABLE_FAMILY,
                    "table": TABLE_NAME,
                    "name": set_name,
                    "elem": to_add,
                }}
            })
    if commands:
        _run_nft_batch(nft_path, commands, timeout=timeout)


def apply_panic(nft_path, snapshot=None, timeout=15):
    if snapshot is None:
        snapshot = list_table(nft_path)
    if snapshot.present:
        return False
    apply_batch(nft_path, panic_ruleset(), False, timeout=timeout)
    return True
