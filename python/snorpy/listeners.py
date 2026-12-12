import ipaddress
import os
import socket
import struct

from .util import canonical_ip_address


def _decode_proc_addr(hex_addr, family):
    """Decode Linux /proc/net/tcp{,6} hex IP:PORT into (ip_str, port)."""
    ip_hex, port_hex = hex_addr.split(":", 1)
    port = int(port_hex, 16)
    if family == 4:
        raw = struct.pack("=I", int(ip_hex, 16))
        return socket.inet_ntop(socket.AF_INET, raw), port
    words = [int(ip_hex[i:i + 8], 16) for i in range(0, 32, 8)]
    raw = struct.pack("=4I", *words)
    addr = ipaddress.IPv6Address(raw)
    if addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped), port
    return str(addr), port


def parse_proc_net_tcp(text, family, states=("0A",)):
    """Parse /proc/net/tcp or /proc/net/tcp6 lines matching socket state hex codes."""
    results = []
    want_states = {state.upper() for state in states}
    lines = text.splitlines()
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        state = parts[3].upper()
        if state not in want_states:
            continue
        try:
            local_ip, local_port = _decode_proc_addr(parts[1], family)
            remote_ip, remote_port = _decode_proc_addr(parts[2], family)
        except (ValueError, OSError, struct.error):
            continue
        results.append({
            "local_ip": local_ip,
            "local_port": local_port,
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "state": state,
        })
    return results


def active_tcp_listeners(proc_tcp="/proc/net/tcp", proc_tcp6="/proc/net/tcp6"):
    """Return active TCP listening (ip, port) tuples from procfs."""
    listeners = []
    seen = set()
    for path, family in ((proc_tcp, 4), (proc_tcp6, 6)):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                content = handle.read()
        except OSError:
            continue
        for entry in parse_proc_net_tcp(content, family, states=("0A",)):
            item = (entry["local_ip"], entry["local_port"])
            if item not in seen:
                seen.add(item)
                listeners.append(item)
    return listeners


def _addresses_conflict(bind_addr, listener_ip):
    """Return True if binding bind_addr overlaps with an existing listener_ip."""
    if bind_addr in ("0.0.0.0", "::", "") or listener_ip in ("0.0.0.0", "::", ""):
        return True
    try:
        return canonical_ip_address(bind_addr) == canonical_ip_address(listener_ip)
    except ValueError:
        return bind_addr == listener_ip


def find_port_collisions(bind_addr, ports, listeners):
    """Return sorted list of ports in `ports` that collide with active listeners."""
    colliding = []
    for port in ports:
        for listener_ip, listener_port in listeners:
            if listener_port == port and _addresses_conflict(bind_addr, listener_ip):
                colliding.append((port, listener_ip))
                break
    return colliding


def active_ssh_connection():
    """Return (client_ip, server_port) from SSH_CONNECTION if present and valid."""
    raw = os.environ.get("SSH_CONNECTION", "").strip()
    if not raw:
        return None
    parts = raw.split()
    if len(parts) < 4:
        return None
    try:
        client_ip = str(canonical_ip_address(parts[0]))
        server_port = int(parts[3])
    except ValueError:
        return None
    if server_port < 1 or server_port > 65535:
        return None
    return client_ip, server_port
