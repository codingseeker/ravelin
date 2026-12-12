import ipaddress
import json
import time
from dataclasses import dataclass
from typing import Iterable, Optional

from .util import (
    atomic_write,
    canonical_ip_address,
    canonical_ip_network,
    log_json,
    rfc3339_now,
    stable_json,
)

DEFAULT_MAX_ENTRIES = 10000


@dataclass
class BlockEntry:
    ip: str
    expires: float
    reason: str = "autoblock"
    sid: Optional[int] = None
    strikes: int = 1

    def as_dict(self):
        item = {
            "ip": self.ip,
            "expires": int(self.expires),
            "reason": self.reason,
        }
        if self.sid is not None:
            item["sid"] = self.sid
        if self.strikes > 1:
            item["strikes"] = self.strikes
        return item


def normalize_ip(value):
    if not isinstance(value, str):
        return None
    try:
        return str(canonical_ip_address(value))
    except (TypeError, ValueError):
        pass
    try:
        net = canonical_ip_network(value)
        if net.prefixlen == net.max_prefixlen:
            return str(net.network_address)
        return str(net)
    except (TypeError, ValueError):
        return None


def cap_entries(entries: Iterable[BlockEntry],
                max_entries: Optional[int] = DEFAULT_MAX_ENTRIES,
                now: Optional[float] = None):
    """Deduplicate active entries and deterministically evict soonest-expiring ones."""
    if now is None:
        now = time.time()
    by_ip = {}
    for entry in entries:
        if entry.expires <= now:
            continue
        existing = by_ip.get(entry.ip)
        if existing is None or entry.expires > existing.expires:
            by_ip[entry.ip] = entry
    active = list(by_ip.values())
    if max_entries is not None:
        if max_entries <= 0:
            return []
        if len(active) > max_entries:
            # Sort soonest-expiring (and lexicographically smallest IP on ties)
            # first so eviction is deterministic across runs.
            active.sort(key=lambda item: (item.expires, item.ip))
            active = active[len(active) - max_entries:]
    active.sort(key=lambda item: (item.ip, item.expires))
    return active


def load_entries(path, now=None, max_entries=DEFAULT_MAX_ENTRIES):
    if now is None:
        now = time.time()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            doc = json.load(handle)
    except (OSError, ValueError):
        return []
    if not isinstance(doc, dict):
        return []
    entries = []
    raw_entries = doc.get("entries")
    if isinstance(raw_entries, list):
        for item in raw_entries:
            if not isinstance(item, dict):
                continue
            text = normalize_ip(item.get("ip"))
            if text is None:
                continue
            expires = item.get("expires", now)
            if not isinstance(expires, (int, float)) or expires <= now:
                continue
            reason = item.get("reason", "autoblock")
            if not isinstance(reason, str):
                reason = "autoblock"
            sid = item.get("sid")
            if not isinstance(sid, int):
                sid = None
            strikes = item.get("strikes", 1)
            if not isinstance(strikes, int) or strikes < 1:
                strikes = 1
            entries.append(BlockEntry(text, float(expires), reason, sid, strikes))
    else:
        ips = doc.get("ips")
        if isinstance(ips, list):
            for item in ips:
                text = normalize_ip(item)
                if text is not None:
                    entries.append(BlockEntry(text, now + 3600, "legacy", None))
    return cap_entries(entries, max_entries=max_entries, now=now)


def load_ips(path, now=None, limit=DEFAULT_MAX_ENTRIES):
    return [entry.ip for entry in load_entries(path, now=now, max_entries=limit)]


def write_entries(path, entries: Iterable[BlockEntry], now=None,
                  max_entries=DEFAULT_MAX_ENTRIES):
    if now is None:
        now = time.time()
    ordered = cap_entries(entries, max_entries=max_entries, now=now)
    payload = {
        "version": 2,
        "generated_at": rfc3339_now(),
        "entries": [entry.as_dict() for entry in ordered],
    }
    atomic_write(path, stable_json(payload, indent=2))
    return ordered


def report_write_error(path, error):
    log_json({
        "event": "denylist_write_error",
        "path": path,
        "error": str(error),
    })
