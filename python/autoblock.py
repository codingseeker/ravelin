#!/usr/bin/env python3

import argparse
import ipaddress
import json
import os
import signal
import sys
import time
from datetime import datetime, timezone

DEFAULT_LOG = "/var/log/ravelin/honeypot.jsonl"
DEFAULT_OUT = "/run/ravelin/denylist.json"
DEFAULT_AUTOBLOCK_LOG = "/var/log/ravelin/autoblock.jsonl"
DEFAULT_TTL = 3600
DEFAULT_MAX = 10000

SKIP_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


def rfc3339_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ensure_parent(path):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o755, exist_ok=True)


class Autoblock:
    def __init__(self, log_path, out_path, ttl, max_entries, autoblock_log,
                 dry_run):
        self.log_path = log_path
        self.out_path = out_path
        self.ttl = ttl
        self.max_entries = max_entries
        self.autoblock_log = autoblock_log
        self.dry_run = dry_run
        self.entries = {}
        self.stop = False
        self.dirty = False
        self.last_write = 0.0
        self.last_evict = time.monotonic()
        try:
            self.offset = os.path.getsize(log_path)
        except OSError:
            self.offset = 0

    def log_event(self, event):
        ensure_parent(self.autoblock_log)
        payload = {"ts": rfc3339_now()}
        payload.update(event)
        line = json.dumps(payload, separators=(",", ":"))
        with open(self.autoblock_log, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def report_write_error(self, error):
        payload = {
            "event": "write_error",
            "path": self.out_path,
            "error": str(error),
        }
        sys.stderr.write(json.dumps(payload, separators=(",", ":")) + "\n")
        sys.stderr.flush()
        try:
            self.log_event(payload)
        except OSError:
            pass

    def write_output(self):
        if self.dry_run:
            return True
        payload = {
            "generated_at": rfc3339_now(),
            "ips": sorted(self.entries),
        }
        tmp = self.out_path + ".tmp"
        try:
            ensure_parent(self.out_path)
            with open(tmp, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(payload, separators=(",", ":")) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.out_path)
            self.dirty = False
            return True
        except OSError as error:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            self.report_write_error(error)
            return False

    def skipped(self, text):
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            return True
        return any(address in network for network in SKIP_NETWORKS)

    def add(self, text, now):
        if self.skipped(text):
            return
        expiry = now + self.ttl
        if text not in self.entries:
            self.log_event({
                "event": "block",
                "ip": text,
                "expires": int(expiry),
            })
        self.entries[text] = expiry
        while len(self.entries) > self.max_entries:
            oldest = min(self.entries, key=self.entries.get)
            del self.entries[oldest]
            self.log_event({
                "event": "unblock",
                "ip": oldest,
                "reason": "max_entries",
            })
        self.dirty = True

    def evict(self, now):
        expired = [
            text for text, expiry in self.entries.items()
            if expiry <= now
        ]
        for text in expired:
            del self.entries[text]
            self.log_event({
                "event": "unblock",
                "ip": text,
                "reason": "ttl",
            })
            self.dirty = True

    def process_line(self, line, now):
        try:
            payload = json.loads(line)
        except ValueError:
            return
        if not isinstance(payload, dict):
            return
        if payload.get("event") != "connect":
            return
        src_ip = payload.get("src_ip")
        if isinstance(src_ip, str):
            self.add(src_ip, now)

    def read_new(self, now):
        try:
            size = os.path.getsize(self.log_path)
        except OSError:
            return
        if size < self.offset:
            self.offset = 0
        if size == self.offset:
            return
        with open(self.log_path, "r", encoding="utf-8",
                  errors="replace") as handle:
            handle.seek(self.offset)
            data = handle.read()
            self.offset = handle.tell()
        for line in data.splitlines():
            if line.strip():
                self.process_line(line, now)

    def request_stop(self, signum, frame):
        self.stop = True

    def run(self):
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)
        sys.stderr.write(json.dumps({
            "event": "autoblock_start",
            "out": self.out_path,
            "ttl": self.ttl,
            "dry_run": self.dry_run,
        }, separators=(",", ":")) + "\n")
        sys.stderr.flush()
        if self.write_output():
            self.last_write = time.time()
        else:
            self.last_write = 0.0
        while not self.stop:
            now = time.time()
            self.read_new(now)
            if time.monotonic() - self.last_evict >= 60:
                self.evict(now)
                self.last_evict = time.monotonic()
            if self.dirty and now - self.last_write >= 5:
                if self.write_output():
                    self.dirty = False
                    self.last_write = now
            time.sleep(1)
        self.evict(time.time())
        if not self.write_output():
            return 1
        return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="ravelin autoblock")
    parser.add_argument("--log", default=DEFAULT_LOG)
    parser.add_argument("--out", default=DEFAULT_OUT)
    parser.add_argument("--ttl", type=int, default=DEFAULT_TTL)
    parser.add_argument("--max", type=int, default=DEFAULT_MAX)
    parser.add_argument("--autoblock-log", default=DEFAULT_AUTOBLOCK_LOG)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if args.ttl <= 0:
        sys.stderr.write("autoblock: --ttl must be positive\n")
        return 2
    if args.max <= 0:
        sys.stderr.write("autoblock: --max must be positive\n")
        return 2
    worker = Autoblock(
        args.log,
        args.out,
        args.ttl,
        args.max,
        args.autoblock_log,
        args.dry_run,
    )
    return worker.run()


if __name__ == "__main__":
    sys.exit(main())
