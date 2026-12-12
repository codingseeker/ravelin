import ipaddress
import json
import os
import signal
import sys
import time
from collections import deque
from dataclasses import dataclass
from typing import Optional

from .denylist import BlockEntry, load_entries, write_entries
from .errors import SnorpyError, ValidationError
from .sync import ApplyOptions, apply, report_validation_error
from .util import (
    canonical_ip_address,
    canonical_ip_network,
    ensure_parent,
    log_json,
    rfc3339_now,
)

SKIP_NETWORKS = tuple(ipaddress.ip_network(item) for item in (
    "0.0.0.0/8",
    "127.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "::1/128",
    "::/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
))


@dataclass
class CorrelatorConfig:
    honeypot_log: str
    alerts_log: str
    output_path: str
    event_log: str
    ttl: int
    max_entries: int
    allowlist: tuple
    sources: tuple
    block_on_honeypot_tag: bool
    dry_run: bool
    apply_enabled: bool
    apply_interval: float
    policy_path: str
    nft_path: str = "nft"
    runtime_path: Optional[str] = None
    rules_path: Optional[str] = None
    denylist_path: Optional[str] = None
    fingerprint_path: Optional[str] = None
    lock_path: Optional[str] = None
    min_hits: int = 1
    hit_window_seconds: int = 60
    require_established: bool = True
    udp_min_hits: int = 3
    udp_window_seconds: int = 60
    admin_allow_cidrs: tuple = ()
    max_event_log_bytes: int = 50 * 1024 * 1024
    subnet_dampen_threshold: int = 0
    subnet_window_seconds: int = 300
    subnet_escalate: bool = False
    cooldown_seconds: int = 0
    repeat_ttl_multiplier: int = 2
    max_ttl_seconds: int = 86400


class Correlator:
    def __init__(self, config):
        if config.min_hits < 1 or config.hit_window_seconds < 1:
            raise ValidationError("min_hits and hit_window_seconds must be >= 1")
        if config.udp_min_hits < 1 or config.udp_window_seconds < 1:
            raise ValidationError("udp_min_hits and udp_window_seconds must be >= 1")
        self.config = config
        self.entries = {}
        self.hit_windows = {}
        self.last_seen = {}
        self.offender_history = {}
        self.subnet_windows = {}
        self.subnet_dampen_logged = {}
        self.stop = False
        self.dirty = False
        self.last_apply = -config.apply_interval
        self.offsets = {}
        self.allowlist = tuple(
            canonical_ip_network(item) for item in config.allowlist)
        self.admin_allow_cidrs = tuple(
            canonical_ip_network(item) for item in config.admin_allow_cidrs)
        self._load_existing()

    def _load_existing(self):
        for entry in load_entries(
                self.config.output_path, max_entries=self.config.max_entries):
            if self._skipped(entry.ip):
                self.dirty = True
                continue
            self.entries[entry.ip] = entry

    def _rotate_event_log_if_needed(self):
        limit = getattr(self.config, "max_event_log_bytes", 0)
        if not limit or limit <= 0:
            return
        try:
            size = os.path.getsize(self.config.event_log)
        except OSError:
            return
        if size >= limit:
            try:
                os.replace(self.config.event_log, f"{self.config.event_log}.1")
            except OSError:
                pass

    def _write_event(self, event):
        payload = {"ts": rfc3339_now()}
        payload.update(event)
        line = json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
        try:
            ensure_parent(self.config.event_log)
            self._rotate_event_log_if_needed()
            with open(self.config.event_log, "a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            log_json({
                "event": "correlator_log_error",
                "path": self.config.event_log,
                "error": str(exc),
            })
        sys.stderr.write(line)
        sys.stderr.flush()

    def _skipped(self, text):
        try:
            target = canonical_ip_network(text)
        except ValueError:
            return True
        for group in (SKIP_NETWORKS, self.admin_allow_cidrs, self.allowlist):
            for network in group:
                if target.version == network.version and target.overlaps(network):
                    return True
        return False

    @staticmethod
    def _subnet_key(address_str):
        addr = canonical_ip_address(address_str)
        prefix = 24 if addr.version == 4 else 64
        return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))

    def _record_offender_eviction(self, target, entry, now):
        cap = max(4096, self.config.max_entries * 4)
        if len(self.offender_history) >= cap and target not in self.offender_history:
            overflow = len(self.offender_history) - cap + 1
            oldest = sorted(
                self.offender_history,
                key=lambda k: self.offender_history[k][1],
            )[:overflow]
            for key in oldest:
                del self.offender_history[key]
        self.offender_history[target] = (entry.strikes, now)

    def _scaled_ttl(self, address, base_ttl, now):
        hist = self.offender_history.get(address)
        if hist is None:
            return base_ttl, 1
        prev_strikes, last_evict = hist
        if now - last_evict > self.config.max_ttl_seconds:
            return base_ttl, 1
        strikes = prev_strikes + 1
        mult = max(1, self.config.repeat_ttl_multiplier)
        scaled = base_ttl * (mult ** min(strikes - 1, 10))
        return min(scaled, self.config.max_ttl_seconds), strikes

    def _handle_subnet_dampen(self, address, ttl, sid, now):
        threshold = self.config.subnet_dampen_threshold
        if threshold <= 0:
            return False
        subnet = self._subnet_key(address)
        if subnet in self.entries:
            return True
        window = self.config.subnet_window_seconds
        cap = max(1024, self.config.max_entries)
        if len(self.subnet_windows) >= cap and subnet not in self.subnet_windows:
            stale = [
                k for k, items in self.subnet_windows.items()
                if not items or now - max(items.values()) >= window
            ]
            for k in stale:
                del self.subnet_windows[k]
            if len(self.subnet_windows) >= cap:
                oldest = min(
                    self.subnet_windows,
                    key=lambda k: max(self.subnet_windows[k].values()) if self.subnet_windows[k] else 0.0,
                )
                del self.subnet_windows[oldest]
        bucket = self.subnet_windows.setdefault(subnet, {})
        expired_ips = [ip for ip, ts in bucket.items() if now - ts >= window]
        for ip in expired_ips:
            del bucket[ip]
        bucket[address] = now
        if len(bucket) < threshold:
            return False

        if self.config.subnet_escalate and not self._skipped(subnet):
            subnet_net = ipaddress.ip_network(subnet, strict=False)
            for existing in list(self.entries):
                try:
                    existing_net = ipaddress.ip_network(existing, strict=False)
                except ValueError:
                    continue
                if existing_net.version == subnet_net.version and existing_net.subnet_of(subnet_net):
                    del self.entries[existing]
            expiry = now + min(ttl, self.config.max_ttl_seconds)
            self.entries[subnet] = BlockEntry(
                subnet, expiry, "subnet-dampen",
                sid if isinstance(sid, int) else None,
            )
            self.last_seen[subnet] = now
            self._write_event({
                "event": "subnet_escalate",
                "subnet": subnet,
                "expires": int(expiry),
                "hits": len(bucket),
            })
            self._evict_max(now)
            self.dirty = True
            return True

        last_logged = self.subnet_dampen_logged.get(subnet, -window)
        if now - last_logged >= window:
            self.subnet_dampen_logged[subnet] = now
            self._write_event({
                "event": "subnet_dampened",
                "subnet": subnet,
                "hits": len(bucket),
            })
        return True

    def add(self, text, reason, sid=None, ttl=None, now=None):
        if now is None:
            now = time.time()
        try:
            address = str(canonical_ip_address(text))
        except (TypeError, ValueError):
            return False
        if self._skipped(address):
            return False

        if address in self.entries:
            if self.config.cooldown_seconds > 0:
                prev_seen = self.last_seen.get(address, -self.config.cooldown_seconds)
                if now - prev_seen < self.config.cooldown_seconds:
                    return False
            existing = self.entries[address]
            base_ttl = ttl if ttl is not None else self.config.ttl
            expiry = now + base_ttl
            self.entries[address] = BlockEntry(
                address, expiry, reason,
                sid if isinstance(sid, int) else existing.sid,
                existing.strikes,
            )
            self.last_seen[address] = now
            self.dirty = True
            return True

        base_ttl = ttl if ttl is not None else self.config.ttl
        effective_ttl, strikes = self._scaled_ttl(address, base_ttl, now)

        if self._handle_subnet_dampen(address, effective_ttl, sid, now):
            return False

        expiry = now + effective_ttl
        event_payload = {
            "event": "block",
            "ip": address,
            "expires": int(expiry),
            "reason": reason,
        }
        if strikes > 1:
            event_payload["strikes"] = strikes
        self._write_event(event_payload)
        self.entries[address] = BlockEntry(
            address, expiry, reason, sid if isinstance(sid, int) else None, strikes)
        self.last_seen[address] = now
        self._evict_max(now)
        self.dirty = True
        return True

    def _evict_max(self, now):
        while len(self.entries) > self.config.max_entries:
            oldest = min(
                self.entries,
                key=lambda key: (self.entries[key].expires, key))
            entry = self.entries.pop(oldest)
            self.last_seen.pop(oldest, None)
            self._record_offender_eviction(oldest, entry, now)
            self._write_event({
                "event": "unblock",
                "ip": oldest,
                "reason": "max_entries",
            })
            self.dirty = True

    def evict(self, now=None):
        if now is None:
            now = time.time()
        expired = [
            text for text, entry in self.entries.items()
            if entry.expires <= now
        ]
        for text in expired:
            entry = self.entries.pop(text)
            self.last_seen.pop(text, None)
            self._record_offender_eviction(text, entry, now)
            self._write_event({
                "event": "unblock",
                "ip": text,
                "reason": "ttl",
            })
            self.dirty = True
        self._evict_max(now)

    def write_output(self, now=None):
        if self.config.dry_run:
            return True
        try:
            write_entries(
                self.config.output_path,
                self.entries.values(),
                now,
                max_entries=self.config.max_entries,
            )
        except OSError as exc:
            self._write_event({
                "event": "write_error",
                "path": self.config.output_path,
                "error": str(exc),
            })
            return False
        return True

    def apply_now(self):
        if not self.config.apply_enabled or self.config.dry_run:
            return True
        options = ApplyOptions(
            policy_path=self.config.policy_path,
            runtime_path=self.config.runtime_path,
            rules_path=self.config.rules_path,
            denylist_path=self.config.denylist_path or self.config.output_path,
            fingerprint_path=self.config.fingerprint_path,
            lock_path=self.config.lock_path,
            nft_path=self.config.nft_path,
            panic_on_error=True,
        )
        try:
            report = apply(options)
        except ValidationError as exc:
            report_validation_error(exc, options)
            return False
        except SnorpyError as exc:
            log_json({
                "event": "correlator_apply_error",
                "reason": str(exc),
            })
            return False
        log_json(report)
        return True

    def _record_hit(self, text, bucket, required_hits, window_seconds, now):
        try:
            address = str(ipaddress.ip_address(text))
        except (TypeError, ValueError):
            return False
        if self._skipped(address):
            return False
        if required_hits <= 1:
            return True
        cap = max(4096, self.config.max_entries * 4)
        if len(self.hit_windows) >= cap:
            stale = [
                key for key, (entries, win) in self.hit_windows.items()
                if not entries or now - entries[-1] >= win
            ]
            for key in stale:
                del self.hit_windows[key]
            if len(self.hit_windows) >= cap:
                # Hard-bound hit tracking memory under sustained unique-IP scan storms.
                overflow = len(self.hit_windows) - cap + 1
                oldest_keys = sorted(
                    self.hit_windows,
                    key=lambda k: self.hit_windows[k][0][-1] if self.hit_windows[k][0] else 0.0,
                )[:overflow]
                for key in oldest_keys:
                    del self.hit_windows[key]
        key = (address, bucket)
        bucket_state = self.hit_windows.get(key)
        if bucket_state is None:
            entries = deque()
            self.hit_windows[key] = (entries, window_seconds)
        else:
            entries, _ = bucket_state
            self.hit_windows[key] = (entries, window_seconds)
        while entries and now - entries[0] >= window_seconds:
            entries.popleft()
        entries.append(now)
        if len(entries) >= required_hits:
            entries.clear()
            return True
        return False

    def process_line(self, line, source, now=None):
        if now is None:
            now = time.time()
        try:
            payload = json.loads(line)
        except ValueError:
            return
        if not isinstance(payload, dict):
            return
        if source == "honeypot":
            if "honeypot" not in self.config.sources:
                return
            if payload.get("event") != "connect":
                return
            src_ip = payload.get("src_ip")
            if not isinstance(src_ip, str):
                return
            proto = str(payload.get("proto", "tcp")).lower()
            established = payload.get("established", proto == "tcp")
            if self.config.require_established and established is not True:
                return
            if proto == "udp":
                required_hits = max(
                    self.config.min_hits, self.config.udp_min_hits)
                window = self.config.udp_window_seconds
                bucket = "honeypot:udp"
            else:
                required_hits = self.config.min_hits
                window = self.config.hit_window_seconds
                bucket = "honeypot"
            if self._record_hit(src_ip, bucket, required_hits, window, now):
                self.add(src_ip, "honeypot", now=now)
            return
        if "alerts" not in self.config.sources:
            return
        is_block = payload.get("block") is True
        is_tag = bool(
            self.config.block_on_honeypot_tag and payload.get("honeypot_tag"))
        if not is_block and not is_tag:
            return
        src_ip = payload.get("src")
        if not isinstance(src_ip, str):
            return
        if self.config.require_established and payload.get("established") is False:
            return
        proto = str(payload.get("proto", "")).lower()
        if proto == "udp" and payload.get("established") is not True:
            required_hits = max(self.config.min_hits, self.config.udp_min_hits)
            window = self.config.udp_window_seconds
            bucket = "alerts:udp"
        else:
            required_hits = self.config.min_hits
            window = self.config.hit_window_seconds
            bucket = "alerts"
        if not self._record_hit(src_ip, bucket, required_hits, window, now):
            return
        sid = payload.get("sid")
        ttl = payload.get("ttl_seconds")
        if not isinstance(ttl, int) or ttl <= 0:
            ttl = None
        if is_block:
            reason = f"sid:{sid}" if isinstance(sid, int) else "alert"
            self.add(src_ip, reason, sid=sid, ttl=ttl, now=now)
            return
        self.add(src_ip, "honeypot-tag", sid=sid, ttl=ttl, now=now)

    def tail(self, path, source, now=None):
        try:
            size = os.path.getsize(path)
        except OSError:
            return
        offset = self.offsets.get(path, size)
        if size < offset:
            offset = 0
        if size == offset:
            self.offsets[path] = offset
            return
        with open(path, "rb") as handle:
            handle.seek(offset)
            raw = handle.read()
        last_nl = raw.rfind(b"\n")
        if last_nl < 0:
            self.offsets[path] = offset
            return
        self.offsets[path] = offset + last_nl + 1
        data = raw[:last_nl + 1].decode("utf-8", errors="replace")
        for line in data.splitlines():
            if line.strip():
                self.process_line(line, source, now)

    def _tick(self):
        now = time.time()
        self.tail(self.config.honeypot_log, "honeypot", now)
        self.tail(self.config.alerts_log, "alerts", now)
        self.evict(now)
        if self.dirty and time.monotonic() - self.last_apply >= self.config.apply_interval:
            self.last_apply = time.monotonic()
            if self.write_output():
                if self.apply_now():
                    self.dirty = False

    def request_stop(self, signum=None, frame=None):
        self.stop = True

    def run(self):
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)
        log_json({
            "event": "correlator_start",
            "output": self.config.output_path,
            "ttl": self.config.ttl,
            "sources": list(self.config.sources),
            "apply": self.config.apply_enabled,
            "dry_run": self.config.dry_run,
        })
        for path in (self.config.honeypot_log, self.config.alerts_log):
            try:
                self.offsets[path] = os.path.getsize(path)
            except OSError:
                self.offsets[path] = 0
        while not self.stop:
            self._tick()
            time.sleep(1)
        self.evict(time.time())
        self.write_output()
        self.apply_now()
        return 0
