import asyncio
import base64
import errno
import json
import os
import signal
import sys
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

from .listeners import active_tcp_listeners, find_port_collisions
from .schema import BANNER_PROFILES, MAX_BANNER_BYTES


def resolve_banner(banner=None, banner_profile=None):
    """Return a bounded, static, read-only decoy banner in bytes."""
    if banner is None and banner_profile:
        text = BANNER_PROFILES.get(banner_profile, BANNER_PROFILES["openssh"])
    elif banner is not None:
        text = banner
    else:
        text = BANNER_PROFILES["openssh"]
    if isinstance(text, bytes):
        raw = text
    else:
        raw = str(text).encode("utf-8", errors="replace")
    raw = raw.replace(b"\x00", b"")
    if len(raw) > MAX_BANNER_BYTES:
        raw = raw[:MAX_BANNER_BYTES]
    if not raw.endswith(b"\n"):
        if len(raw) + 2 > MAX_BANNER_BYTES:
            raw = raw[:MAX_BANNER_BYTES - 2]
        raw += b"\r\n"
    return raw


def rfc3339_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
    RATE_TABLE_CAP = 4096

    def __init__(self, bind, ports, log_path, banner, read_timeout,
                 max_read, rate_limit, rate_window,
                 role="generic", collision_policy="fail",
                 max_connections=128, max_log_bytes=50 * 1024 * 1024,
                 listener_probe=None, banner_profile=""):
        self.bind = bind
        self.ports = list(ports)
        self.log_path = log_path
        self.banner_profile = banner_profile or ""
        self.banner = resolve_banner(banner, self.banner_profile)
        self.read_timeout = read_timeout
        self.max_read = max_read
        self.rate_limit = rate_limit
        self.rate_window = rate_window
        self.role = role
        self.collision_policy = collision_policy
        self.max_connections = max_connections
        self.max_log_bytes = max_log_bytes
        self.listener_probe = listener_probe or active_tcp_listeners
        self.rate = defaultdict(deque)
        self.servers = []
        self.bound_ports = []
        self.skipped_ports = []
        self.writers = set()
        self.tasks = set()
        self.stop_event = None

    def _rotate_log_if_needed(self):
        if not self.max_log_bytes or self.max_log_bytes <= 0:
            return
        try:
            size = os.path.getsize(self.log_path)
        except OSError:
            return
        if size >= self.max_log_bytes:
            try:
                os.replace(self.log_path, f"{self.log_path}.1")
            except OSError:
                pass

    def log_event(self, event):
        payload = {"ts": rfc3339_now()}
        payload.update(event)
        line = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        self._rotate_log_if_needed()
        with open(self.log_path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def rate_limited(self, src_ip):
        now = time.monotonic()
        if len(self.rate) >= self.RATE_TABLE_CAP:
            stale = [
                ip for ip, entries in self.rate.items()
                if ip != src_ip and (not entries or now - entries[-1] >= self.rate_window)
            ]
            for ip in stale:
                del self.rate[ip]
            if len(self.rate) >= self.RATE_TABLE_CAP and src_ip not in self.rate:
                overflow = len(self.rate) - self.RATE_TABLE_CAP + 1
                oldest = sorted(
                    self.rate,
                    key=lambda ip: self.rate[ip][-1] if self.rate[ip] else 0.0,
                )[:overflow]
                for ip in oldest:
                    del self.rate[ip]
        window = self.rate[src_ip]
        while window and now - window[0] >= self.rate_window:
            window.popleft()
        if len(window) >= self.rate_limit:
            return True
        window.append(now)
        return False

    def resolve_ports(self):
        """Partition configured ports into bindable vs active-listener collisions."""
        listeners = self.listener_probe()
        collisions = find_port_collisions(self.bind, self.ports, listeners)
        colliding_map = dict(collisions)
        bind_ports = []
        skipped = []
        for port in self.ports:
            if port in colliding_map:
                if self.collision_policy == "skip":
                    skipped.append(port)
                    sys.stderr.write(json.dumps({
                        "event": "honeypot_port_collision",
                        "role": self.role,
                        "port": port,
                        "existing_listener": colliding_map[port],
                        "action": "skipped",
                    }, sort_keys=True, separators=(",", ":")) + "\n")
                    sys.stderr.flush()
                    continue
                raise RuntimeError(
                    f"honeypot port {port} collides with active listener on {colliding_map[port]}"
                )
            bind_ports.append(port)
        return bind_ports, skipped

    async def handle_client(self, reader, writer, dst_port):
        task = asyncio.current_task()
        peer = writer.get_extra_info("peername")
        src_ip = peer[0] if peer else "unknown"
        src_port = peer[1] if peer else 0
        if self.max_connections > 0 and len(self.tasks) >= self.max_connections:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass
            return
        if task is not None:
            self.tasks.add(task)
        try:
            if self.rate_limited(src_ip):
                self.log_event({"event": "rate_limited", "src_ip": src_ip})
                return
            self.writers.add(writer)
            banner_sent = False
            try:
                writer.write(self.banner)
                banner_sent = True
                await writer.drain()
            except (ConnectionError, OSError):
                pass
            data = b""
            try:
                data = await asyncio.wait_for(
                    reader.read(self.max_read), timeout=self.read_timeout)
            except (asyncio.TimeoutError, ConnectionError, OSError):
                data = b""
            self.log_event({
                "event": "connect",
                "proto": "tcp",
                "established": True,
                "role": self.role,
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
        candidate_ports, self.skipped_ports = self.resolve_ports()
        self.bound_ports = []
        for port in candidate_ports:
            try:
                server = await asyncio.start_server(
                    lambda r, w, p=port: self.handle_client(r, w, p),
                    host=self.bind,
                    port=port,
                )
            except OSError as exc:
                if exc.errno == errno.EADDRINUSE and self.collision_policy == "skip":
                    self.skipped_ports.append(port)
                    sys.stderr.write(json.dumps({
                        "event": "honeypot_port_collision",
                        "role": self.role,
                        "port": port,
                        "action": "skipped",
                        "error": str(exc),
                    }, sort_keys=True, separators=(",", ":")) + "\n")
                    sys.stderr.flush()
                    continue
                raise
            self.servers.append(server)
            self.bound_ports.append(port)

        sys.stderr.write(json.dumps({
            "event": "honeypot_start",
            "role": self.role,
            "banner_profile": self.banner_profile or "custom",
            "bind": self.bind,
            "ports": self.bound_ports,
            "skipped_ports": self.skipped_ports,
            "collision_policy": self.collision_policy,
            "log": self.log_path,
        }, sort_keys=True, separators=(",", ":")) + "\n")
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
