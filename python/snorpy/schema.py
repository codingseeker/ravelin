import os
from dataclasses import asdict, dataclass, field, replace
from typing import List

from .errors import ValidationError
from .rules import Rule, compile_rules, load_rules
from .util import (
    ip_address,
    normalize_networks,
    reject_unknown,
    require_bool,
    require_int,
    require_list,
    require_mapping,
    require_str,
)

POLICY_VERSION = 2
POLICY_KEYS = {
    "version", "default_policy", "allow", "engine", "honeypot",
    "autoblock", "paths", "inline_drop", "rules", "rule_files",
    "watchdog_seconds", "network_awareness",
}
ALLOW_KEYS = {"inbound_tcp", "inbound_udp", "icmp", "dhcpv6"}
ENGINE_KEYS = {"enabled", "queue_num", "queue_bypass", "max_queue_len"}
HONEYPOT_KEYS = {
    "enabled", "bind", "ports", "banner", "read_timeout_ms",
    "max_read_bytes", "rate_limit_count", "rate_limit_window_seconds",
    "open_firewall",
}
AUTOBLOCK_KEYS = {
    "enabled", "ttl_seconds", "max_entries", "dry_run", "allowlist",
    "sources", "block_on_honeypot_tag", "min_hits", "hit_window_seconds",
    "require_established", "udp_min_hits", "udp_window_seconds",
}
PATH_KEYS = {
    "runtime_dir", "rules", "runtime", "denylist", "fingerprint", "lock",
    "alerts", "honeypot", "blocks",
}
V1_KEYS = {
    "version", "default_policy", "allow_inbound_tcp", "allow_inbound_udp",
    "allow_icmp", "inline_drop", "nfqueue", "honeypot", "autoblock",
}
AUTOBLOCK_SOURCES = ("honeypot", "alerts")
NETWORK_KEYS = {"enabled", "allow_mdns", "allow_llmnr", "vpn_interfaces",
                "trusted_interfaces", "roaming_seconds", "captive_portal_max_seconds",
                "vpn_endpoints"}

DEFAULT_PATHS = {
    "runtime_dir": "/run/ravelin",
    "rules": "/run/ravelin/rules.json",
    "runtime": "/run/ravelin/runtime.json",
    "denylist": "/run/ravelin/denylist.json",
    "fingerprint": "/run/ravelin/.last-applied-fingerprint",
    "lock": "/run/ravelin/apply.lock",
    "alerts": "/var/log/ravelin/alerts.jsonl",
    "honeypot": "/var/log/ravelin/honeypot.jsonl",
    "blocks": "/var/log/ravelin/blocks.jsonl",
}


@dataclass(frozen=True)
class Paths:
    runtime_dir: str = DEFAULT_PATHS["runtime_dir"]
    rules: str = DEFAULT_PATHS["rules"]
    runtime: str = DEFAULT_PATHS["runtime"]
    denylist: str = DEFAULT_PATHS["denylist"]
    fingerprint: str = DEFAULT_PATHS["fingerprint"]
    lock: str = DEFAULT_PATHS["lock"]
    alerts: str = DEFAULT_PATHS["alerts"]
    honeypot: str = DEFAULT_PATHS["honeypot"]
    blocks: str = DEFAULT_PATHS["blocks"]

    def with_overrides(self, **overrides):
        clean = {key: value for key, value in overrides.items() if value}
        return replace(self, **clean)

    def validate(self):
        for key, value in asdict(self).items():
            require_str(value, f"paths.{key}")
            if not os.path.isabs(value):
                raise ValidationError(f"paths.{key} must be absolute: {value}")
        generated = [
            self.runtime_dir, self.rules, self.runtime, self.denylist,
            self.fingerprint, self.lock, self.alerts, self.honeypot,
            self.blocks,
        ]
        if len(set(generated)) != len(generated):
            raise ValidationError("paths entries must be distinct")


@dataclass(frozen=True)
class EngineConfig:
    enabled: bool = False
    queue_num: int = 100
    queue_bypass: bool = True
    max_queue_len: int = 4096


@dataclass(frozen=True)
class HoneypotConfig:
    enabled: bool = False
    bind: str = "0.0.0.0"
    ports: tuple = (2222,)
    banner: str = "SSH-2.0-OpenSSH_9.3"
    read_timeout_ms: int = 2000
    max_read_bytes: int = 512
    rate_limit_count: int = 10
    rate_limit_window_seconds: int = 60
    open_firewall: bool = True


@dataclass(frozen=True)
class AutoblockConfig:
    enabled: bool = False
    ttl_seconds: int = 3600
    max_entries: int = 10000
    dry_run: bool = False
    allowlist: tuple = ()
    sources: tuple = AUTOBLOCK_SOURCES
    block_on_honeypot_tag: bool = False
    min_hits: int = 1
    hit_window_seconds: int = 60
    require_established: bool = True
    udp_min_hits: int = 3
    udp_window_seconds: int = 60


@dataclass(frozen=True)
class NetworkAwarenessConfig:
    enabled: bool = False
    allow_mdns: bool = False
    allow_llmnr: bool = False
    vpn_interfaces: tuple = ()
    trusted_interfaces: tuple = ()
    roaming_seconds: int = 30
    captive_portal_max_seconds: int = 600
    vpn_endpoints: tuple = ()


@dataclass
class Policy:
    default_policy: str
    allow_inbound_tcp: List[int]
    allow_inbound_udp: List[int]
    allow_icmp: bool
    allow_dhcpv6: bool
    inline_drop: List[str]
    engine: EngineConfig
    honeypot: HoneypotConfig
    autoblock: AutoblockConfig
    network_awareness: NetworkAwarenessConfig
    paths: Paths
    rules: List[Rule]
    source: str
    watchdog_seconds: int = 30
    warnings: List[str] = field(default_factory=list)

    def runtime_dict(self, fingerprint, rule_count):
        return {
            "version": POLICY_VERSION,
            "policy_path": self.source,
            "paths": asdict(self.paths),
            "engine": {
                "enabled": self.engine.enabled,
                "queue_num": self.engine.queue_num,
                "queue_bypass": self.engine.queue_bypass,
                "max_queue_len": self.engine.max_queue_len,
                "rules_path": self.paths.rules,
                "alerts_path": self.paths.alerts,
            },
            "honeypot": {
                "enabled": self.honeypot.enabled,
                "bind": self.honeypot.bind,
                "ports": list(self.honeypot.ports),
                "banner": self.honeypot.banner,
                "read_timeout_ms": self.honeypot.read_timeout_ms,
                "max_read_bytes": self.honeypot.max_read_bytes,
                "rate_limit_count": self.honeypot.rate_limit_count,
                "rate_limit_window_seconds": self.honeypot.rate_limit_window_seconds,
                "open_firewall": self.honeypot.open_firewall,
                "log_path": self.paths.honeypot,
            },
            "autoblock": {
                "enabled": self.autoblock.enabled,
                "ttl_seconds": self.autoblock.ttl_seconds,
                "max_entries": self.autoblock.max_entries,
                "dry_run": self.autoblock.dry_run,
                "allowlist": list(self.autoblock.allowlist),
                "sources": list(self.autoblock.sources),
                "block_on_honeypot_tag": self.autoblock.block_on_honeypot_tag,
                "min_hits": self.autoblock.min_hits,
                "hit_window_seconds": self.autoblock.hit_window_seconds,
                "require_established": self.autoblock.require_established,
                "udp_min_hits": self.autoblock.udp_min_hits,
                "udp_window_seconds": self.autoblock.udp_window_seconds,
                "denylist_path": self.paths.denylist,
                "event_log_path": self.paths.blocks,
            },
            "network_awareness": asdict(self.network_awareness),
            "watchdog_seconds": self.watchdog_seconds,
            "rule_count": rule_count,
            "fingerprint": fingerprint,
        }

    def fingerprint_dict(self, compiled_rules, denylist):
        return {
            "version": POLICY_VERSION,
            "policy_path": self.source,
            "paths": asdict(self.paths),
            "default_policy": self.default_policy,
            "allow_inbound_tcp": sorted(self.allow_inbound_tcp),
            "allow_inbound_udp": sorted(self.allow_inbound_udp),
            "allow_icmp": self.allow_icmp,
            "allow_dhcpv6": self.allow_dhcpv6,
            "inline_drop": sorted(self.inline_drop),
            "engine": asdict(self.engine),
            "honeypot": asdict(self.honeypot),
            "autoblock": asdict(self.autoblock),
            "network_awareness": asdict(self.network_awareness),
            "watchdog_seconds": self.watchdog_seconds,
            "rules": compiled_rules,
            "denylist": sorted(denylist),
        }


def _port_list(value, context):
    require_list(value, context)
    result = []
    seen = set()
    for index, item in enumerate(value):
        require_int(item, f"{context}[{index}]", 1, 65535)
        if item not in seen:
            seen.add(item)
            result.append(item)
    return sorted(result)


def _migrate_v1(doc, source):
    reject_unknown(doc, V1_KEYS, "policy")
    if doc.get("version") != 1:
        raise ValidationError("version must be 1 or 2")
    nfqueue = doc.get("nfqueue", {})
    if not isinstance(nfqueue, dict):
        raise ValidationError("nfqueue must be a mapping")
    honeypot = doc.get("honeypot", {})
    if not isinstance(honeypot, dict):
        raise ValidationError("honeypot must be a mapping")
    autoblock = doc.get("autoblock", {})
    if not isinstance(autoblock, dict):
        raise ValidationError("autoblock must be a mapping")
    paths = {}
    if honeypot.get("log_path"):
        paths["honeypot"] = honeypot["log_path"]
    migrated = {
        "version": 2,
        "default_policy": doc.get("default_policy", "drop"),
        "allow": {
            "inbound_tcp": doc.get("allow_inbound_tcp", []),
            "inbound_udp": doc.get("allow_inbound_udp", []),
            "icmp": doc.get("allow_icmp", True),
            "dhcpv6": True,
        },
        "inline_drop": doc.get("inline_drop", []),
        "engine": {
            "enabled": nfqueue.get("enabled", False),
            "queue_num": nfqueue.get("queue_num", 100),
            "queue_bypass": True,
            "max_queue_len": 4096,
        },
        "honeypot": {
            "enabled": honeypot.get("enabled", False),
            "ports": honeypot.get("ports", [2222]),
            "bind": "0.0.0.0",
            "banner": "SSH-2.0-OpenSSH_9.3",
            "read_timeout_ms": 2000,
            "max_read_bytes": 512,
            "rate_limit_count": 10,
            "rate_limit_window_seconds": 60,
            "open_firewall": True,
        },
        "autoblock": {
            "enabled": autoblock.get("enabled", False),
            "ttl_seconds": autoblock.get("ttl_seconds", 3600),
            "max_entries": autoblock.get("max_entries", 10000),
            "dry_run": autoblock.get("dry_run", False),
            "allowlist": [],
            "sources": list(AUTOBLOCK_SOURCES),
            "block_on_honeypot_tag": False,
            "min_hits": 1,
            "hit_window_seconds": 60,
            "require_established": True,
            "udp_min_hits": 3,
            "udp_window_seconds": 60,
        },
        "paths": paths,
        "rules": [],
        "rule_files": [],
        "watchdog_seconds": 30,
    }
    return migrated, ["policy schema v1 migrated to v2"]


def _validate_paths(doc):
    if doc is None:
        doc = {}
    require_mapping(doc, "paths")
    reject_unknown(doc, PATH_KEYS, "paths")
    merged = dict(DEFAULT_PATHS)
    merged.update(doc)
    paths = Paths(
        runtime_dir=require_str(merged["runtime_dir"], "paths.runtime_dir"),
        rules=require_str(merged["rules"], "paths.rules"),
        runtime=require_str(merged["runtime"], "paths.runtime"),
        denylist=require_str(merged["denylist"], "paths.denylist"),
        fingerprint=require_str(merged["fingerprint"], "paths.fingerprint"),
        lock=require_str(merged["lock"], "paths.lock"),
        alerts=require_str(merged["alerts"], "paths.alerts"),
        honeypot=require_str(merged["honeypot"], "paths.honeypot"),
        blocks=require_str(merged["blocks"], "paths.blocks"),
    )
    paths.validate()
    return paths


def _validate_allow(doc):
    if doc is None:
        doc = {}
    require_mapping(doc, "allow")
    reject_unknown(doc, ALLOW_KEYS, "allow")
    tcp = _port_list(doc.get("inbound_tcp", []), "allow.inbound_tcp")
    udp = _port_list(doc.get("inbound_udp", []), "allow.inbound_udp")
    icmp = require_bool(doc.get("icmp", True), "allow.icmp")
    dhcpv6 = require_bool(doc.get("dhcpv6", True), "allow.dhcpv6")
    return tcp, udp, icmp, dhcpv6


def _validate_engine(doc):
    if doc is None:
        doc = {}
    require_mapping(doc, "engine")
    reject_unknown(doc, ENGINE_KEYS, "engine")
    enabled = require_bool(doc.get("enabled", False), "engine.enabled")
    queue_num = require_int(doc.get("queue_num", 100), "engine.queue_num", 0, 65535)
    queue_bypass = require_bool(
        doc.get("queue_bypass", True), "engine.queue_bypass")
    if not queue_bypass:
        raise ValidationError(
            "engine.queue_bypass must be true: a non-bypass queue bricks "
            "connectivity when the engine is stopped")
    max_queue_len = require_int(
        doc.get("max_queue_len", 4096), "engine.max_queue_len", 1, 10**6)
    return EngineConfig(
        enabled=enabled, queue_num=queue_num,
        queue_bypass=queue_bypass, max_queue_len=max_queue_len)


def _validate_honeypot(doc):
    if doc is None:
        doc = {}
    require_mapping(doc, "honeypot")
    reject_unknown(doc, HONEYPOT_KEYS, "honeypot")
    enabled = require_bool(doc.get("enabled", False), "honeypot.enabled")
    bind = require_str(doc.get("bind", "0.0.0.0"), "honeypot.bind")
    ip_address(bind, "honeypot.bind")
    ports = tuple(_port_list(doc.get("ports", [2222]), "honeypot.ports"))
    if enabled and not ports:
        raise ValidationError("honeypot.ports must not be empty when enabled")
    banner = require_str(
        doc.get("banner", "SSH-2.0-OpenSSH_9.3"), "honeypot.banner")
    read_timeout_ms = require_int(
        doc.get("read_timeout_ms", 2000), "honeypot.read_timeout_ms",
        1, 600000)
    max_read_bytes = require_int(
        doc.get("max_read_bytes", 512), "honeypot.max_read_bytes", 1, 65536)
    rate_count = require_int(
        doc.get("rate_limit_count", 10), "honeypot.rate_limit_count", 1, 10**9)
    rate_window = require_int(
        doc.get("rate_limit_window_seconds", 60),
        "honeypot.rate_limit_window_seconds", 1, MAX_DAYS)
    open_firewall = require_bool(
        doc.get("open_firewall", True), "honeypot.open_firewall")
    return HoneypotConfig(
        enabled=enabled, bind=bind, ports=ports, banner=banner,
        read_timeout_ms=read_timeout_ms, max_read_bytes=max_read_bytes,
        rate_limit_count=rate_count,
        rate_limit_window_seconds=rate_window,
        open_firewall=open_firewall,
    )


MAX_DAYS = 366 * 24 * 60 * 60


def _validate_autoblock(doc):
    if doc is None:
        doc = {}
    require_mapping(doc, "autoblock")
    reject_unknown(doc, AUTOBLOCK_KEYS, "autoblock")
    enabled = require_bool(doc.get("enabled", False), "autoblock.enabled")
    ttl = require_int(
        doc.get("ttl_seconds", 3600), "autoblock.ttl_seconds", 1, MAX_DAYS)
    max_entries = require_int(
        doc.get("max_entries", 10000), "autoblock.max_entries", 1, 10**9)
    dry_run = require_bool(doc.get("dry_run", False), "autoblock.dry_run")
    allowlist = tuple(normalize_networks(
        doc.get("allowlist", []), "autoblock.allowlist"))
    raw_sources = require_list(
        doc.get("sources", list(AUTOBLOCK_SOURCES)), "autoblock.sources")
    sources = []
    for index, item in enumerate(raw_sources):
        if item not in AUTOBLOCK_SOURCES:
            raise ValidationError(
                f"autoblock.sources[{index}] must be one of: "
                f"{', '.join(AUTOBLOCK_SOURCES)}")
        if item not in sources:
            sources.append(item)
    block_on_tag = require_bool(
        doc.get("block_on_honeypot_tag", False),
        "autoblock.block_on_honeypot_tag")
    min_hits = require_int(
        doc.get("min_hits", 1), "autoblock.min_hits", 1, 10**6)
    hit_window = require_int(
        doc.get("hit_window_seconds", 60),
        "autoblock.hit_window_seconds", 1, MAX_DAYS)
    require_established = require_bool(
        doc.get("require_established", True),
        "autoblock.require_established")
    udp_min_hits = require_int(
        doc.get("udp_min_hits", 3), "autoblock.udp_min_hits", 1, 10**6)
    udp_window = require_int(
        doc.get("udp_window_seconds", 60),
        "autoblock.udp_window_seconds", 1, MAX_DAYS)
    return AutoblockConfig(
        enabled=enabled, ttl_seconds=ttl, max_entries=max_entries,
        dry_run=dry_run, allowlist=allowlist, sources=tuple(sources),
        block_on_honeypot_tag=block_on_tag,
        min_hits=min_hits, hit_window_seconds=hit_window,
        require_established=require_established,
        udp_min_hits=udp_min_hits, udp_window_seconds=udp_window,
    )


def _validate_network_awareness(doc):
    if doc is None:
        doc = {}
    require_mapping(doc, "network_awareness")
    reject_unknown(doc, NETWORK_KEYS, "network_awareness")
    def names(key):
        values = require_list(doc.get(key, []), f"network_awareness.{key}")
        result = []
        for i, value in enumerate(values):
            value = require_str(value, f"network_awareness.{key}[{i}]")
            if not value or len(value) > 15 or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.*-" for c in value):
                raise ValidationError(f"invalid interface pattern: {value}")
            if value not in result:
                result.append(value)
        return tuple(sorted(result))
    return NetworkAwarenessConfig(
        enabled=require_bool(doc.get("enabled", False), "network_awareness.enabled"),
        allow_mdns=require_bool(doc.get("allow_mdns", False), "network_awareness.allow_mdns"),
        allow_llmnr=require_bool(doc.get("allow_llmnr", False), "network_awareness.allow_llmnr"),
        vpn_interfaces=names("vpn_interfaces"),
        trusted_interfaces=names("trusted_interfaces"),
        roaming_seconds=require_int(doc.get("roaming_seconds", 30), "network_awareness.roaming_seconds", 0, MAX_DAYS),
        captive_portal_max_seconds=require_int(doc.get("captive_portal_max_seconds", 600), "network_awareness.captive_portal_max_seconds", 1, 3600),
        vpn_endpoints=tuple(normalize_networks(doc.get("vpn_endpoints", []), "network_awareness.vpn_endpoints")),
    )


def validate_policy_doc(doc, source="<policy>", pcre2_enabled=None):
    require_mapping(doc, "policy")
    version = doc.get("version")
    if version == 1:
        doc, warnings = _migrate_v1(doc, source)
    elif version == 2:
        warnings = []
    else:
        raise ValidationError("version must be 1 or 2")
    reject_unknown(doc, POLICY_KEYS, "policy")
    default_policy = doc.get("default_policy", "drop")
    if default_policy != "drop":
        raise ValidationError(
            "default_policy must be 'drop': default-deny is mandatory")
    tcp, udp, icmp, dhcpv6 = _validate_allow(doc.get("allow"))
    engine = _validate_engine(doc.get("engine"))
    honeypot = _validate_honeypot(doc.get("honeypot"))
    autoblock = _validate_autoblock(doc.get("autoblock"))
    network_awareness = _validate_network_awareness(doc.get("network_awareness"))
    paths = _validate_paths(doc.get("paths"))
    inline_drop = normalize_networks(
        doc.get("inline_drop", []), "inline_drop")
    watchdog = require_int(
        doc.get("watchdog_seconds", 30), "watchdog_seconds", 0, MAX_DAYS)
    base_dir = os.path.dirname(os.path.abspath(source)) if source != "<policy>" else os.getcwd()
    rules = load_rules(
        doc.get("rules", []), require_list(doc.get("rule_files", []), "rule_files"),
        base_dir, pcre2_enabled=pcre2_enabled)
    return Policy(
        default_policy=default_policy,
        allow_inbound_tcp=tcp,
        allow_inbound_udp=udp,
        allow_icmp=icmp,
        allow_dhcpv6=dhcpv6,
        inline_drop=inline_drop,
        engine=engine,
        honeypot=honeypot,
        autoblock=autoblock,
        network_awareness=network_awareness,
        paths=paths,
        rules=rules,
        source=source,
        watchdog_seconds=watchdog,
        warnings=warnings,
    )


def load_policy(path):
    try:
        import yaml
    except ImportError as exc:
        raise ValidationError(
            "PyYAML is required: install python3-pyyaml (or python-yaml)") from exc
    try:
        with open(path, "r", encoding="utf-8") as handle:
            doc = yaml.safe_load(handle)
    except OSError as exc:
        raise ValidationError(f"cannot read policy {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ValidationError(f"invalid YAML in {path}: {exc}") from exc
    return validate_policy_doc(doc or {}, os.path.abspath(path))


def compiled_rules(policy):
    return compile_rules(policy.rules)
