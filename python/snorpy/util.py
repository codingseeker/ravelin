import errno
import ipaddress
import json
import os
import sys
import tempfile
from datetime import datetime, timezone

from .errors import ValidationError

MISSING = object()


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def rfc3339_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log_json(payload, stream=None):
    target = stream if stream is not None else sys.stderr
    target.write(json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n")
    target.flush()


def reject_unknown(mapping, allowed, context):
    if not isinstance(mapping, dict):
        raise ValidationError(f"{context} must be a mapping")
    unknown = sorted(set(mapping) - set(allowed))
    if unknown:
        raise ValidationError(
            f"{context} has unknown key(s): {', '.join(unknown)}")


def require_mapping(value, context):
    if not isinstance(value, dict):
        raise ValidationError(f"{context} must be a mapping")
    return value


def require_bool(value, context):
    if not isinstance(value, bool):
        raise ValidationError(f"{context} must be a boolean")
    return value


def require_int(value, context, minimum=None, maximum=None):
    if not is_int(value):
        raise ValidationError(f"{context} must be an integer")
    if minimum is not None and value < minimum:
        raise ValidationError(f"{context} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ValidationError(f"{context} must be <= {maximum}")
    return value


def require_str(value, context, allow_empty=False):
    if not isinstance(value, str):
        raise ValidationError(f"{context} must be a string")
    if not allow_empty and not value:
        raise ValidationError(f"{context} must not be empty")
    if "\x00" in value:
        raise ValidationError(f"{context} must not contain NUL")
    return value


def require_list(value, context):
    if not isinstance(value, list):
        raise ValidationError(f"{context} must be a list")
    return value


def strip_ip_zone(value):
    text = value.strip()
    if "/" in text:
        host, sep, prefix = text.partition("/")
        return f"{host.split('%', 1)[0]}{sep}{prefix}"
    return text.split("%", 1)[0]


def canonical_ip_address(value):
    if not isinstance(value, str):
        raise ValueError("IP address must be a string")
    addr = ipaddress.ip_address(strip_ip_zone(value))
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def canonical_ip_network(value):
    if not isinstance(value, str):
        raise ValueError("IP network must be a string")
    net = ipaddress.ip_network(strip_ip_zone(value), strict=False)
    if net.version == 6 and net.prefixlen > 96 and net.network_address.ipv4_mapped is not None:
        return ipaddress.ip_network(
            f"{net.network_address.ipv4_mapped}/{net.prefixlen - 96}",
            strict=False,
        )
    return net


def ip_address(value, context):
    try:
        return canonical_ip_address(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"{context} must be a valid IP address: {value}") from exc


def ip_network(value, context):
    try:
        return canonical_ip_network(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"{context} must be a valid IP or CIDR: {value}") from exc


def normalize_network(value, context):
    return str(ip_network(value, context))


def normalize_ip(value, context):
    return str(ip_address(value, context))


def normalize_networks(values, context):
    require_list(values, context)
    result = []
    seen = set()
    for index, item in enumerate(values):
        network = normalize_network(item, f"{context}[{index}]")
        if network not in seen:
            seen.add(network)
            result.append(network)
    return result


def parse_port_value(value, context):
    if not is_int(value):
        raise ValidationError(f"{context} must be an integer")
    if value < 0 or value > 65535:
        raise ValidationError(f"{context} must be between 0 and 65535")
    return value


def parse_port_spec(value, context):
    if value == "any":
        return []
    if is_int(value):
        port = parse_port_value(value, context)
        return [(port, port)]
    if isinstance(value, str):
        text = value.strip()
        if text == "any":
            return []
        if ":" in text:
            low, high = text.split(":", 1)
            try:
                low_port = int(low)
                high_port = int(high) if high else 65535
            except ValueError as exc:
                raise ValidationError(f"{context} has an invalid port range: {value}") from exc
            parse_port_value(low_port, context)
            parse_port_value(high_port, context)
            if low_port > high_port:
                raise ValidationError(f"{context} range start exceeds end: {value}")
            return [(low_port, high_port)]
        try:
            port = int(text)
        except ValueError as exc:
            raise ValidationError(f"{context} has an invalid port: {value}") from exc
        parse_port_value(port, context)
        return [(port, port)]
    if isinstance(value, list):
        ranges = []
        for index, item in enumerate(value):
            ranges.extend(parse_port_spec(item, f"{context}[{index}]"))
        return merge_port_ranges(ranges)
    raise ValidationError(f"{context} must be 'any', a port, a range, or a list")


def merge_port_ranges(ranges):
    if not ranges:
        return []
    ordered = sorted(ranges)
    merged = [list(ordered[0])]
    for low, high in ordered[1:]:
        if low <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], high)
        else:
            merged.append([low, high])
    return [(low, high) for low, high in merged]


def ensure_parent(path):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, mode=0o755, exist_ok=True)
    return parent


def atomic_write(path, text, mode=0o644):
    parent = ensure_parent(path)
    fd, tmp = tempfile.mkstemp(prefix=".ravelin-", dir=parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        try:
            dir_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except OSError:
            return
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_text_if_exists(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR):
            return None
        raise


def stable_json(value, indent=None):
    if indent is None:
        return json.dumps(value, sort_keys=True, separators=(",", ":"))
    return json.dumps(value, sort_keys=True, indent=indent) + "\n"
