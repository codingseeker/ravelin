import ipaddress
import json
import time
from dataclasses import dataclass
from typing import Iterable, Optional

from .util import atomic_write, log_json, rfc3339_now, stable_json


@dataclass
class BlockEntry:
    ip: str
    expires: float
    reason: str = "autoblock"
    sid: Optional[int] = None

    def as_dict(self):
        item = {
            "ip": self.ip,
            "expires": int(self.expires),
            "reason": self.reason,
        }
        if self.sid is not None:
            item["sid"] = self.sid
        return item


def normalize_ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except (TypeError, ValueError):
        return None


def load_entries(path, now=None):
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
            entries.append(BlockEntry(text, float(expires), reason, sid))
    else:
        ips = doc.get("ips")
        if isinstance(ips, list):
            for item in ips:
                text = normalize_ip(item)
                if text is not None:
                    entries.append(BlockEntry(text, now + 3600, "legacy", None))
    return entries


def load_ips(path, now=None, limit=None):
    result = []
    seen = set()
    for entry in load_entries(path, now):
        if entry.ip in seen:
            continue
        seen.add(entry.ip)
        result.append(entry.ip)
        if limit is not None and len(result) >= limit:
            break
    return result


def write_entries(path, entries: Iterable[BlockEntry], now=None):
    if now is None:
        now = time.time()
    ordered = sorted(
        (entry for entry in entries if entry.expires > now),
        key=lambda item: (item.ip, item.expires),
    )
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
