import ipaddress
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
DEFAULT_MAX_LOG_BYTES = 50 * 1024 * 1024
MAX_BANNER_BYTES = 256
PROFILES = (
    "standard",
    "server",
    "server-edge",
    "server-internal",
    "edge-web",
    "app-node",
    "bastion",
)


def is_server_profile(profile):
    return profile != "standard"
HONEYPOT_ROLES = ("generic", "edge", "internal", "bastion")
COLLISION_POLICIES = ("fail", "skip")
BANNER_PROFILES = {
    "openssh": "SSH-2.0-OpenSSH_9.3",
    "http": "HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nConnection: close\r\n\r\n",
    "redis": "-ERR operation not permitted",
    "telnet": "Ubuntu 24.04 LTS\r\nlogin: ",
    "smtp": "220 mail.local ESMTP Postfix",
    "generic": "SSH-2.0-OpenSSH_9.3",
}

POLICY_KEYS = {
    "version", "profile", "default_policy", "allow", "engine", "honeypot",
    "autoblock", "paths", "inline_drop", "admin_allow_cidrs",
    "protected_ports", "reload", "forwarding", "rules", "rule_files",
    "watchdog_seconds",
}
ALLOW_KEYS = {"inbound_tcp", "inbound_udp", "icmp", "dhcpv6"}
PROTECTED_PORT_KEYS = {"tcp", "udp"}
RELOAD_KEYS = {"safe_apply", "confirm_timeout_seconds", "preserve_active_ssh"}
FORWARDING_KEYS = {"enabled", "sources", "queue_size", "journald", "syslog", "webhook"}
FORWARD_JOURNALD_KEYS = {"enabled", "socket"}
FORWARD_SYSLOG_KEYS = {"enabled", "address", "tag"}
FORWARD_WEBHOOK_KEYS = {"enabled", "url", "timeout_ms", "bearer_token"}
FORWARDING_SOURCES = ("alerts", "blocks", "honeypot")
ENGINE_KEYS = {
    "enabled", "queue_num", "queue_bypass", "max_queue_len",
    "max_alerts_bytes",
}
HONEYPOT_KEYS = {
    "enabled", "bind", "ports", "banner", "banner_profile",
    "read_timeout_ms", "max_read_bytes", "rate_limit_count",
    "rate_limit_window_seconds", "open_firewall", "role",
    "collision_policy", "max_connections", "max_log_bytes",
}
AUTOBLOCK_KEYS = {
    "enabled", "ttl_seconds", "max_entries", "dry_run", "allowlist",
    "sources", "block_on_honeypot_tag", "min_hits", "hit_window_seconds",
    "require_established", "udp_min_hits", "udp_window_seconds",
    "max_event_log_bytes", "subnet_dampen_threshold",
    "subnet_window_seconds", "subnet_escalate", "cooldown_seconds",
    "repeat_ttl_multiplier", "max_ttl_seconds",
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
class ProtectedPorts:
    tcp: tuple = ()
    udp: tuple = ()


@dataclass(frozen=True)
class ReloadConfig:
    safe_apply: bool = False
    confirm_timeout_seconds: int = 60
    preserve_active_ssh: bool = False


@dataclass(frozen=True)
class EngineConfig:
    enabled: bool = False
    queue_num: int = 100
    queue_bypass: bool = True
    max_queue_len: int = 4096
    max_alerts_bytes: int = DEFAULT_MAX_LOG_BYTES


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
    role: str = "generic"
    collision_policy: str = "fail"
    max_connections: int = 128
    max_log_bytes: int = DEFAULT_MAX_LOG_BYTES
    banner_profile: str = ""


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
    max_event_log_bytes: int = DEFAULT_MAX_LOG_BYTES
    subnet_dampen_threshold: int = 0
    subnet_window_seconds: int = 300
    subnet_escalate: bool = False
    cooldown_seconds: int = 0
    repeat_ttl_multiplier: int = 2
    max_ttl_seconds: int = 86400


@dataclass(frozen=True)
class JournaldForwardConfig:
    enabled: bool = False
    socket: str = "/run/systemd/journal/socket"


@dataclass(frozen=True)
class SyslogForwardConfig:
    enabled: bool = False
    address: str = "/dev/log"
    tag: str = "ravelin"


@dataclass(frozen=True)
class WebhookForwardConfig:
    enabled: bool = False
    url: str = ""
    timeout_ms: int = 3000
    bearer_token: str = ""


@dataclass(frozen=True)
class ForwardingConfig:
    enabled: bool = False
    sources: tuple = ("alerts", "blocks")
    queue_size: int = 256
    journald: JournaldForwardConfig = field(default_factory=JournaldForwardConfig)
    syslog: SyslogForwardConfig = field(default_factory=SyslogForwardConfig)
    webhook: WebhookForwardConfig = field(default_factory=WebhookForwardConfig)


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
    paths: Paths
    rules: List[Rule]
    source: str
    watchdog_seconds: int = 30
    profile: str = "standard"
    admin_allow_cidrs: tuple = ()
    protected_ports: ProtectedPorts = field(default_factory=ProtectedPorts)
    reload: ReloadConfig = field(default_factory=ReloadConfig)
    forwarding: ForwardingConfig = field(default_factory=ForwardingConfig)
    warnings: List[str] = field(default_factory=list)

    def effective_allowlist(self):
        return tuple(dict.fromkeys((*self.autoblock.allowlist, *self.admin_allow_cidrs)))

    def runtime_dict(self, fingerprint, rule_count):
        return {
            "version": POLICY_VERSION,
            "profile": self.profile,
            "policy_path": self.source,
            "paths": asdict(self.paths),
            "admin_allow_cidrs": list(self.admin_allow_cidrs),
            "protected_ports": {
                "tcp": list(self.protected_ports.tcp),
                "udp": list(self.protected_ports.udp),
            },
            "reload": asdict(self.reload),
            "engine": {
                "enabled": self.engine.enabled,
                "queue_num": self.engine.queue_num,
                "queue_bypass": self.engine.queue_bypass,
                "max_queue_len": self.engine.max_queue_len,
                "max_alerts_bytes": self.engine.max_alerts_bytes,
                "rules_path": self.paths.rules,
                "alerts_path": self.paths.alerts,
            },
            "honeypot": {
                "enabled": self.honeypot.enabled,
                "bind": self.honeypot.bind,
                "ports": list(self.honeypot.ports),
                "banner": self.honeypot.banner,
                "banner_profile": self.honeypot.banner_profile,
                "read_timeout_ms": self.honeypot.read_timeout_ms,
                "max_read_bytes": self.honeypot.max_read_bytes,
                "rate_limit_count": self.honeypot.rate_limit_count,
                "rate_limit_window_seconds": self.honeypot.rate_limit_window_seconds,
                "open_firewall": self.honeypot.open_firewall,
                "role": self.honeypot.role,
                "collision_policy": self.honeypot.collision_policy,
                "max_connections": self.honeypot.max_connections,
                "max_log_bytes": self.honeypot.max_log_bytes,
                "log_path": self.paths.honeypot,
            },
            "autoblock": {
                "enabled": self.autoblock.enabled,
                "ttl_seconds": self.autoblock.ttl_seconds,
                "max_entries": self.autoblock.max_entries,
                "dry_run": self.autoblock.dry_run,
                "allowlist": list(self.effective_allowlist()),
                "sources": list(self.autoblock.sources),
                "block_on_honeypot_tag": self.autoblock.block_on_honeypot_tag,
                "min_hits": self.autoblock.min_hits,
                "hit_window_seconds": self.autoblock.hit_window_seconds,
                "require_established": self.autoblock.require_established,
                "udp_min_hits": self.autoblock.udp_min_hits,
                "udp_window_seconds": self.autoblock.udp_window_seconds,
                "max_event_log_bytes": self.autoblock.max_event_log_bytes,
                "subnet_dampen_threshold": self.autoblock.subnet_dampen_threshold,
                "subnet_window_seconds": self.autoblock.subnet_window_seconds,
                "subnet_escalate": self.autoblock.subnet_escalate,
                "cooldown_seconds": self.autoblock.cooldown_seconds,
                "repeat_ttl_multiplier": self.autoblock.repeat_ttl_multiplier,
                "max_ttl_seconds": self.autoblock.max_ttl_seconds,
                "denylist_path": self.paths.denylist,
                "event_log_path": self.paths.blocks,
            },
            "forwarding": {
                "enabled": self.forwarding.enabled,
                "sources": list(self.forwarding.sources),
                "queue_size": self.forwarding.queue_size,
                "journald": asdict(self.forwarding.journald),
                "syslog": asdict(self.forwarding.syslog),
                "webhook": asdict(self.forwarding.webhook),
            },
            "watchdog_seconds": self.watchdog_seconds,
            "rule_count": rule_count,
            "fingerprint": fingerprint,
        }

    def fingerprint_dict(self, compiled_rules, denylist):
        return {
            "version": POLICY_VERSION,
            "profile": self.profile,
            "policy_path": self.source,
            "paths": asdict(self.paths),
            "default_policy": self.default_policy,
            "allow_inbound_tcp": sorted(self.allow_inbound_tcp),
            "allow_inbound_udp": sorted(self.allow_inbound_udp),
            "allow_icmp": self.allow_icmp,
            "allow_dhcpv6": self.allow_dhcpv6,
            "inline_drop": sorted(self.inline_drop),
            "admin_allow_cidrs": sorted(self.admin_allow_cidrs),
            "protected_ports": {
                "tcp": sorted(self.protected_ports.tcp),
                "udp": sorted(self.protected_ports.udp),
            },
            "reload": asdict(self.reload),
            "engine": asdict(self.engine),
            "honeypot": asdict(self.honeypot),
            "autoblock": asdict(self.autoblock),
            "forwarding": {
                "enabled": self.forwarding.enabled,
                "sources": list(self.forwarding.sources),
                "queue_size": self.forwarding.queue_size,
                "journald": asdict(self.forwarding.journald),
                "syslog": asdict(self.forwarding.syslog),
                "webhook": asdict(self.forwarding.webhook),
            },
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
    max_alerts_bytes = require_int(
        doc.get("max_alerts_bytes", DEFAULT_MAX_LOG_BYTES),
        "engine.max_alerts_bytes", 1024, 10**10)
    return EngineConfig(
        enabled=enabled, queue_num=queue_num,
        queue_bypass=queue_bypass, max_queue_len=max_queue_len,
        max_alerts_bytes=max_alerts_bytes)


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
    banner_profile = doc.get("banner_profile", "")
    if banner_profile is None:
        banner_profile = ""
    if banner_profile != "":
        require_str(banner_profile, "honeypot.banner_profile")
        if banner_profile not in BANNER_PROFILES:
            raise ValidationError(
                f"honeypot.banner_profile must be one of: {', '.join(sorted(BANNER_PROFILES))}")
    default_banner = BANNER_PROFILES.get(banner_profile, "SSH-2.0-OpenSSH_9.3")
    banner = require_str(
        doc.get("banner", default_banner), "honeypot.banner")
    if len(banner.encode("utf-8")) > MAX_BANNER_BYTES:
        raise ValidationError(
            f"honeypot.banner exceeds {MAX_BANNER_BYTES} bytes")
    for ch in banner:
        code = ord(ch)
        if code < 32 and ch not in ("\r", "\n", "\t"):
            raise ValidationError("honeypot.banner contains invalid control character")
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
    role = require_str(doc.get("role", "generic"), "honeypot.role")
    if role not in HONEYPOT_ROLES:
        raise ValidationError(
            f"honeypot.role must be one of: {', '.join(HONEYPOT_ROLES)}")
    collision_policy = require_str(
        doc.get("collision_policy", "fail"), "honeypot.collision_policy")
    if collision_policy not in COLLISION_POLICIES:
        raise ValidationError(
            f"honeypot.collision_policy must be one of: {', '.join(COLLISION_POLICIES)}")
    max_connections = require_int(
        doc.get("max_connections", 128), "honeypot.max_connections", 1, 65535)
    max_log_bytes = require_int(
        doc.get("max_log_bytes", DEFAULT_MAX_LOG_BYTES),
        "honeypot.max_log_bytes", 1024, 10**10)
    return HoneypotConfig(
        enabled=enabled, bind=bind, ports=ports, banner=banner,
        read_timeout_ms=read_timeout_ms, max_read_bytes=max_read_bytes,
        rate_limit_count=rate_count,
        rate_limit_window_seconds=rate_window,
        open_firewall=open_firewall,
        role=role,
        collision_policy=collision_policy,
        max_connections=max_connections,
        max_log_bytes=max_log_bytes,
        banner_profile=banner_profile,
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
    max_event_log_bytes = require_int(
        doc.get("max_event_log_bytes", DEFAULT_MAX_LOG_BYTES),
        "autoblock.max_event_log_bytes", 1024, 10**10)
    subnet_dampen_threshold = require_int(
        doc.get("subnet_dampen_threshold", 0),
        "autoblock.subnet_dampen_threshold", 0, 100000)
    subnet_window_seconds = require_int(
        doc.get("subnet_window_seconds", 300),
        "autoblock.subnet_window_seconds", 1, MAX_DAYS)
    subnet_escalate = require_bool(
        doc.get("subnet_escalate", False),
        "autoblock.subnet_escalate")
    cooldown_seconds = require_int(
        doc.get("cooldown_seconds", 0),
        "autoblock.cooldown_seconds", 0, MAX_DAYS)
    repeat_ttl_multiplier = require_int(
        doc.get("repeat_ttl_multiplier", 2),
        "autoblock.repeat_ttl_multiplier", 1, 8)
    max_ttl_seconds = require_int(
        doc.get("max_ttl_seconds", 86400),
        "autoblock.max_ttl_seconds", 1, MAX_DAYS)
    return AutoblockConfig(
        enabled=enabled, ttl_seconds=ttl, max_entries=max_entries,
        dry_run=dry_run, allowlist=allowlist, sources=tuple(sources),
        block_on_honeypot_tag=block_on_tag,
        min_hits=min_hits, hit_window_seconds=hit_window,
        require_established=require_established,
        udp_min_hits=udp_min_hits, udp_window_seconds=udp_window,
        max_event_log_bytes=max_event_log_bytes,
        subnet_dampen_threshold=subnet_dampen_threshold,
        subnet_window_seconds=subnet_window_seconds,
        subnet_escalate=subnet_escalate,
        cooldown_seconds=cooldown_seconds,
        repeat_ttl_multiplier=repeat_ttl_multiplier,
        max_ttl_seconds=max_ttl_seconds,
    )


def _validate_protected_ports(doc):
    if doc is None:
        return ProtectedPorts()
    if isinstance(doc, list):
        return ProtectedPorts(tcp=tuple(_port_list(doc, "protected_ports")), udp=())
    require_mapping(doc, "protected_ports")
    reject_unknown(doc, PROTECTED_PORT_KEYS, "protected_ports")
    tcp = tuple(_port_list(doc.get("tcp", []), "protected_ports.tcp"))
    udp = tuple(_port_list(doc.get("udp", []), "protected_ports.udp"))
    return ProtectedPorts(tcp=tcp, udp=udp)


def _validate_reload(doc, profile):
    if doc is None:
        doc = {}
    require_mapping(doc, "reload")
    reject_unknown(doc, RELOAD_KEYS, "reload")
    is_server = is_server_profile(profile)
    safe_apply = require_bool(
        doc.get("safe_apply", False), "reload.safe_apply")
    confirm_timeout = require_int(
        doc.get("confirm_timeout_seconds", 60),
        "reload.confirm_timeout_seconds", 1, 3600)
    preserve_active_ssh = require_bool(
        doc.get("preserve_active_ssh", is_server),
        "reload.preserve_active_ssh")
    return ReloadConfig(
        safe_apply=safe_apply,
        confirm_timeout_seconds=confirm_timeout,
        preserve_active_ssh=preserve_active_ssh,
    )


def _validate_forwarding(doc):
    if doc is None:
        doc = {}
    require_mapping(doc, "forwarding")
    reject_unknown(doc, FORWARDING_KEYS, "forwarding")
    enabled = require_bool(doc.get("enabled", False), "forwarding.enabled")
    raw_sources = require_list(
        doc.get("sources", ["alerts", "blocks"]), "forwarding.sources")
    sources = []
    for index, item in enumerate(raw_sources):
        if item not in FORWARDING_SOURCES:
            raise ValidationError(
                f"forwarding.sources[{index}] must be one of: "
                f"{', '.join(FORWARDING_SOURCES)}")
        if item not in sources:
            sources.append(item)
    queue_size = require_int(
        doc.get("queue_size", 256), "forwarding.queue_size", 16, 8192)

    j_doc = doc.get("journald", {}) or {}
    require_mapping(j_doc, "forwarding.journald")
    reject_unknown(j_doc, FORWARD_JOURNALD_KEYS, "forwarding.journald")
    j_enabled = require_bool(j_doc.get("enabled", False), "forwarding.journald.enabled")
    j_socket = require_str(
        j_doc.get("socket", "/run/systemd/journal/socket"),
        "forwarding.journald.socket")
    if not os.path.isabs(j_socket):
        raise ValidationError("forwarding.journald.socket must be absolute")

    s_doc = doc.get("syslog", {}) or {}
    require_mapping(s_doc, "forwarding.syslog")
    reject_unknown(s_doc, FORWARD_SYSLOG_KEYS, "forwarding.syslog")
    s_enabled = require_bool(s_doc.get("enabled", False), "forwarding.syslog.enabled")
    s_addr = require_str(s_doc.get("address", "/dev/log"), "forwarding.syslog.address")
    s_tag = require_str(s_doc.get("tag", "ravelin"), "forwarding.syslog.tag")

    w_doc = doc.get("webhook", {}) or {}
    require_mapping(w_doc, "forwarding.webhook")
    reject_unknown(w_doc, FORWARD_WEBHOOK_KEYS, "forwarding.webhook")
    w_enabled = require_bool(w_doc.get("enabled", False), "forwarding.webhook.enabled")
    w_url = require_str(w_doc.get("url", ""), "forwarding.webhook.url", allow_empty=not w_enabled)
    if w_enabled and not (w_url.startswith("http://") or w_url.startswith("https://")):
        raise ValidationError("forwarding.webhook.url must start with http:// or https://")
    w_timeout = require_int(
        w_doc.get("timeout_ms", 3000), "forwarding.webhook.timeout_ms", 100, 30000)
    w_token = require_str(
        w_doc.get("bearer_token", ""), "forwarding.webhook.bearer_token", allow_empty=True)

    return ForwardingConfig(
        enabled=enabled,
        sources=tuple(sources),
        queue_size=queue_size,
        journald=JournaldForwardConfig(enabled=j_enabled, socket=j_socket),
        syslog=SyslogForwardConfig(enabled=s_enabled, address=s_addr, tag=s_tag),
        webhook=WebhookForwardConfig(
            enabled=w_enabled, url=w_url, timeout_ms=w_timeout, bearer_token=w_token),
    )


def _networks_overlap(nets_a, nets_b):
    parsed_a = [ipaddress.ip_network(item, strict=False) for item in nets_a]
    parsed_b = [ipaddress.ip_network(item, strict=False) for item in nets_b]
    for net_a in parsed_a:
        for net_b in parsed_b:
            if net_a.version == net_b.version and net_a.overlaps(net_b):
                return str(net_a), str(net_b)
    return None


def _port_overlaps_ranges(port, ranges):
    for low, high in ranges:
        if low <= port <= high:
            return True
    return False


def _validate_admin_and_port_guards(
    profile, tcp, udp, inline_drop, admin_allow_cidrs,
    protected_ports, honeypot, rules,
):
    if is_server_profile(profile) and not (protected_ports.tcp or protected_ports.udp):
        raise ValidationError(
            "server profile requires at least one port in protected_ports")

    for port in protected_ports.tcp:
        if port not in tcp:
            raise ValidationError(
                f"protected_ports.tcp port {port} must be allowed in allow.inbound_tcp")
    for port in protected_ports.udp:
        if port not in udp:
            raise ValidationError(
                f"protected_ports.udp port {port} must be allowed in allow.inbound_udp")

    overlap = _networks_overlap(inline_drop, admin_allow_cidrs)
    if overlap is not None:
        raise ValidationError(
            f"inline_drop ({overlap[0]}) must not overlap admin_allow_cidrs ({overlap[1]})")

    if honeypot.enabled:
        hp_protected = sorted(set(honeypot.ports) & set(protected_ports.tcp))
        if hp_protected:
            raise ValidationError(
                f"honeypot.ports {hp_protected} must not overlap protected_ports.tcp")
        hp_allowed = sorted(set(honeypot.ports) & set(tcp))
        if hp_allowed:
            raise ValidationError(
                f"honeypot.ports {hp_allowed} must not overlap allow.inbound_tcp")

    for rule in rules:
        if rule.action not in ("drop", "block"):
            continue
        if rule.src and admin_allow_cidrs:
            src_overlap = _networks_overlap(rule.src, admin_allow_cidrs)
            if src_overlap is not None:
                raise ValidationError(
                    f"rule sid {rule.sid} ({rule.action}) src {src_overlap[0]} "
                    f"overlaps admin_allow_cidrs ({src_overlap[1]})")
        if rule.src:
            continue
        # Unrestricted source (any): ensure drop/block cannot sever protected admin ports.
        has_dpi = bool(rule.payload or rule.contents or rule.pcre)
        if rule.proto in ("tcp", "any") and protected_ports.tcp:
            if not rule.dport:
                if not has_dpi:
                    raise ValidationError(
                        f"rule sid {rule.sid} ({rule.action}) with src=any and "
                        f"dport=any would drop protected_ports.tcp")
            else:
                for port in protected_ports.tcp:
                    if _port_overlaps_ranges(port, rule.dport):
                        raise ValidationError(
                            f"rule sid {rule.sid} ({rule.action}) targets "
                            f"protected_ports.tcp port {port}")
        if rule.proto in ("udp", "any") and protected_ports.udp:
            if not rule.dport:
                if not has_dpi:
                    raise ValidationError(
                        f"rule sid {rule.sid} ({rule.action}) with src=any and "
                        f"dport=any would drop protected_ports.udp")
            else:
                for port in protected_ports.udp:
                    if _port_overlaps_ranges(port, rule.dport):
                        raise ValidationError(
                            f"rule sid {rule.sid} ({rule.action}) targets "
                            f"protected_ports.udp port {port}")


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
    profile = require_str(doc.get("profile", "standard"), "profile")
    if profile not in PROFILES:
        raise ValidationError(
            f"profile must be one of: {', '.join(PROFILES)}")
    default_policy = doc.get("default_policy", "drop")
    if default_policy != "drop":
        raise ValidationError(
            "default_policy must be 'drop': default-deny is mandatory")
    tcp, udp, icmp, dhcpv6 = _validate_allow(doc.get("allow"))
    admin_allow_cidrs = tuple(normalize_networks(
        doc.get("admin_allow_cidrs", []), "admin_allow_cidrs"))
    protected_ports = _validate_protected_ports(doc.get("protected_ports"))
    reload_cfg = _validate_reload(doc.get("reload"), profile)
    forwarding_cfg = _validate_forwarding(doc.get("forwarding"))
    engine = _validate_engine(doc.get("engine"))
    honeypot = _validate_honeypot(doc.get("honeypot"))
    autoblock = _validate_autoblock(doc.get("autoblock"))
    paths = _validate_paths(doc.get("paths"))
    inline_drop = normalize_networks(
        doc.get("inline_drop", []), "inline_drop")
    watchdog = require_int(
        doc.get("watchdog_seconds", 30), "watchdog_seconds", 0, MAX_DAYS)
    base_dir = os.path.dirname(os.path.abspath(source)) if source != "<policy>" else os.getcwd()
    rules = load_rules(
        doc.get("rules", []), require_list(doc.get("rule_files", []), "rule_files"),
        base_dir, pcre2_enabled=pcre2_enabled)
    _validate_admin_and_port_guards(
        profile, tcp, udp, inline_drop, admin_allow_cidrs,
        protected_ports, honeypot, rules,
    )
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
        paths=paths,
        rules=rules,
        source=source,
        watchdog_seconds=watchdog,
        profile=profile,
        admin_allow_cidrs=admin_allow_cidrs,
        protected_ports=protected_ports,
        reload=reload_cfg,
        forwarding=forwarding_cfg,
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
