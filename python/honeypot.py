#!/usr/bin/env python3
import argparse
import asyncio
import base64
import json
import os
import signal
import sys
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

BANNER = b"SSH-2.0-OpenSSH_9.3\r\n"
MAX_READ = 512
READ_TIMEOUT = 2.0
RATE_LIMIT = 10
RATE_WINDOW = 60.0
DEFAULT_PORTS = "2222"
DEFAULT_LOG = "/var/log/ravelin/honeypot.jsonl"


def rfc3339_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ports(value):
    ports = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            port = int(item)
        except ValueError:
            raise argparse.ArgumentTypeError(f"invalid port: {item}")
        if port < 1 or port > 65535:
            raise argparse.ArgumentTypeError(f"invalid port: {item}")
        if port not in ports:
            ports.append(port)
    if not ports:
        raise argparse.ArgumentTypeError("at least one port is required")
    return ports


def check_log_path(path):
    directory = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(directory) or not os.access(directory, os.W_OK):
        sys.stderr.write(f"honeypot: log path is not writable: {path}\n")
        sys.stderr.write(f"honeypot: directory: {directory}\n")
        sys.stderr.write(
            f"honeypot: fix with: sudo install -d -m 0755 {directory}\n")
        return False
    try:
        with open(path, "a", encoding="utf-8"):
            pass
    except OSError as exc:
        sys.stderr.write(
            f"honeypot: log path is not writable: {path}: {exc}\n")
        sys.stderr.write(
            f"honeypot: fix with: sudo install -d -m 0755 {directory}\n")
        return False
    return True


def set_process_name(name):
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(15, ctypes.c_char_p(name.encode("ascii")), 0, 0, 0)
    except Exception:
        pass


class Honeypot:
    def __init__(self, ports, log_path):
        self.ports = ports
        self.log_path = log_path
        self.rate = defaultdict(deque)
        self.servers = []
        self.writers = set()
        self.tasks = set()
        self.stop_event = None

    def log_event(self, event):
        payload = {"ts": rfc3339_now()}
        payload.update(event)
        line = json.dumps(payload, separators=(",", ":"))
        with open(self.log_path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def rate_limited(self, src_ip):
        now = time.monotonic()
        window = self.rate[src_ip]
        while window and now - window[0] >= RATE_WINDOW:
            window.popleft()
        if len(window) >= RATE_LIMIT:
            return True
        window.append(now)
        return False

    async def handle_client(self, reader, writer, dst_port):
        task = asyncio.current_task()
        if task is not None:
            self.tasks.add(task)
        peer = writer.get_extra_info("peername")
        src_ip = peer[0] if peer else "unknown"
        src_port = peer[1] if peer else 0
        try:
            if self.rate_limited(src_ip):
                self.log_event({"event": "rate_limited", "src_ip": src_ip})
                return
            self.writers.add(writer)
            banner_sent = False
            try:
                writer.write(BANNER)
                banner_sent = True
                await writer.drain()
            except (ConnectionError, OSError):
                pass
            data = b""
            try:
                data = await asyncio.wait_for(
                    reader.read(MAX_READ), timeout=READ_TIMEOUT)
            except (asyncio.TimeoutError, ConnectionError, OSError):
                data = b""
            self.log_event({
                "event": "connect",
                "src_ip": src_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "banner_sent": banner_sent,
                "client_len": len(data),
                "client_bytes_b64": base64.b64encode(data).decode("ascii"),
            })
        finally:
            self.writers.discard(writer)
            if task is not None:
                self.tasks.discard(task)
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

    async def run(self):
        self.stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, self.stop_event.set)
            except (NotImplementedError, RuntimeError):
                pass
        for port in self.ports:
            server = await asyncio.start_server(
                lambda r, w, p=port: self.handle_client(r, w, p),
                host="0.0.0.0",
                port=port,
            )
            self.servers.append(server)
        sys.stderr.write(json.dumps({
            "event": "honeypot_start",
            "ports": self.ports,
            "log": self.log_path,
        }, separators=(",", ":")) + "\n")
        sys.stderr.flush()
        await self.stop_event.wait()
        for server in self.servers:
            server.close()
        await asyncio.gather(
            *(server.wait_closed() for server in self.servers),
            return_exceptions=True,
        )
        for writer in list(self.writers):
            writer.close()
        if self.tasks:
            _, pending = await asyncio.wait(
                list(self.tasks), timeout=1.0)
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description="ravelin honeypot")
    parser.add_argument("--ports", default=DEFAULT_PORTS, type=parse_ports)
    parser.add_argument("--log", default=DEFAULT_LOG)
    args = parser.parse_args(argv)
    if not check_log_path(args.log):
        return 2
    set_process_name("honeypot")
    honeypot = Honeypot(args.ports, args.log)
    try:
        asyncio.run(honeypot.run())
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
