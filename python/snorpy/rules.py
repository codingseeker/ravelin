import glob
import os
import re
from dataclasses import dataclass
from typing import Optional, Tuple

from .errors import ValidationError
from .util import (
    normalize_network,
    normalize_networks,
    parse_port_spec,
    reject_unknown,
    require_bool,
    require_int,
    require_list,
    require_mapping,
)

ACTIONS = ("alert", "drop", "block", "honeypot-tag")
PROTOCOLS = ("tcp", "udp", "icmp", "any")
SID_MIN = 1
SID_MAX = 2**31 - 1
MAX_PAYLOAD = 4096
MAX_MESSAGE = 512
MAX_TAG = 128
MAX_SECONDS = 366 * 24 * 60 * 60

RULE_KEYS = {
    "sid", "rev", "action", "msg", "proto", "src", "dst", "sport",
    "dport", "payload", "threshold", "ttl_seconds", "tag",
}
PAYLOAD_KEYS = {"pattern", "encoding", "nocase", "offset", "depth"}
THRESHOLD_KEYS = {"track", "count", "seconds"}

SNORT_RULE = re.compile(
    r"^(?P<action>alert|drop|block|honeypot-tag)\s+"
    r"(?P<proto>tcp|udp|icmp|any)\s+"
    r"(?P<src>\[[^\]]+\]|\S+)\s+(?P<sport>\[[^\]]+\]|\S+)\s+->\s+"
    r"(?P<dst>\[[^\]]+\]|\S+)\s+(?P<dport>\[[^\]]+\]|\S+)\s*"
    r"\((?P<options>.*)\)\s*$"
)


@dataclass(frozen=True)
class Payload:
    data: bytes
    nocase: bool
    offset: int
    depth: int


@dataclass(frozen=True)
class Threshold:
    track: str
    count: int
    seconds: int


@dataclass(frozen=True)
class Rule:
    sid: int
    rev: int
    action: str
    msg: str
    proto: str
    src: Tuple[str, ...]
    dst: Tuple[str, ...]
    sport: Tuple[Tuple[int, int], ...]
    dport: Tuple[Tuple[int, int], ...]
    payload: Optional[Payload]
    threshold: Optional[Threshold]
    ttl_seconds: int
    tag: str
    source: str

    def engine_dict(self):
        payload = None
        if self.payload is not None:
            payload = {
                "hex": self.payload.data.hex(),
                "nocase": self.payload.nocase,
                "offset": self.payload.offset,
                "depth": self.payload.depth,
            }
        threshold = None
        if self.threshold is not None:
            threshold = {
                "track": self.threshold.track,
                "count": self.threshold.count,
                "seconds": self.threshold.seconds,
            }
        return {
            "sid": self.sid,
            "rev": self.rev,
            "action": self.action,
            "msg": self.msg,
            "proto": self.proto,
            "src": list(self.src),
            "dst": list(self.dst),
            "sport": [list(item) for item in self.sport],
            "dport": [list(item) for item in self.dport],
            "payload": payload,
            "threshold": threshold,
            "ttl_seconds": self.ttl_seconds,
            "tag": self.tag,
        }


def _validate_sid(value, context):
    require_int(value, context, SID_MIN, SID_MAX)
    return value


def _validate_action(value, context):
    if value not in ACTIONS:
        raise ValidationError(
            f"{context} must be one of: {', '.join(ACTIONS)}")
    return value


def _validate_proto(value, context):
    if value not in PROTOCOLS:
        raise ValidationError(
            f"{context} must be one of: {', '.join(PROTOCOLS)}")
    return value


def _validate_message(value, context):
    if not isinstance(value, str):
        raise ValidationError(f"{context} must be a string")
    if len(value.encode("utf-8")) > MAX_MESSAGE:
        raise ValidationError(f"{context} must be at most {MAX_MESSAGE} bytes")
    return value


def _validate_tag(value, context):
    if not isinstance(value, str):
        raise ValidationError(f"{context} must be a string")
    if len(value.encode("utf-8")) > MAX_TAG:
        raise ValidationError(f"{context} must be at most {MAX_TAG} bytes")
    return value


def _addresses(value, context):
    if value is None:
        return ()
    if value == "any":
        return ()
    if isinstance(value, str):
        return (normalize_network(value, context),)
    if isinstance(value, list):
        return tuple(normalize_networks(value, context))
    raise ValidationError(f"{context} must be 'any', a CIDR, or a list")


def _ports(value, context):
    return tuple(parse_port_spec(value, context))


def _payload_from_mapping(value, context):
    require_mapping(value, context)
    reject_unknown(value, PAYLOAD_KEYS, context)
    if "pattern" not in value:
        raise ValidationError(f"{context}.pattern is required")
    pattern = value["pattern"]
    if not isinstance(pattern, str) or not pattern:
        raise ValidationError(f"{context}.pattern must be a non-empty string")
    encoding = value.get("encoding", "ascii")
    if encoding not in ("ascii", "hex"):
        raise ValidationError(f"{context}.encoding must be 'ascii' or 'hex'")
    if encoding == "hex":
        text = pattern.replace(" ", "").replace(":", "")
        try:
            data = bytes.fromhex(text)
        except ValueError as exc:
            raise ValidationError(f"{context}.pattern is not valid hex") from exc
    else:
        data = pattern.encode("utf-8")
    if not data:
        raise ValidationError(f"{context}.pattern must not be empty")
    if len(data) > MAX_PAYLOAD:
        raise ValidationError(
            f"{context}.pattern must be at most {MAX_PAYLOAD} bytes")
    nocase = require_bool(value.get("nocase", False), f"{context}.nocase")
    offset = require_int(value.get("offset", 0), f"{context}.offset", 0, 65535)
    depth = require_int(value.get("depth", 0), f"{context}.depth", 0, 65535)
    if depth and depth < len(data):
        raise ValidationError(f"{context}.depth must be >= pattern length")
    return Payload(data=data, nocase=nocase, offset=offset, depth=depth)


def _payload_from_value(value, context):
    if value is None:
        return None
    if isinstance(value, str):
        return _payload_from_mapping({"pattern": value}, context)
    return _payload_from_mapping(value, context)


def _threshold_from_value(value, context):
    if value is None:
        return None
    require_mapping(value, context)
    reject_unknown(value, THRESHOLD_KEYS, context)
    if "track" not in value:
        raise ValidationError(f"{context}.track is required")
    track = value["track"]
    if track not in ("by_src", "by_dst"):
        raise ValidationError(f"{context}.track must be 'by_src' or 'by_dst'")
    count = require_int(value.get("count"), f"{context}.count", 1, 10**9)
    seconds = require_int(
        value.get("seconds"), f"{context}.seconds", 1, MAX_SECONDS)
    return Threshold(track=track, count=count, seconds=seconds)


def parse_structured_rule(doc, source="<policy>"):
    require_mapping(doc, source)
    reject_unknown(doc, RULE_KEYS, source)
    if "sid" not in doc:
        raise ValidationError(f"{source}: sid is required")
    sid = _validate_sid(doc["sid"], f"{source}.sid")
    rev = require_int(doc.get("rev", 1), f"{source}.rev", 1, SID_MAX)
    action = _validate_action(doc.get("action"), f"{source}.action")
    msg = _validate_message(doc.get("msg", ""), f"{source}.msg")
    proto = _validate_proto(doc.get("proto", "any"), f"{source}.proto")
    src = _addresses(doc.get("src", "any"), f"{source}.src")
    dst = _addresses(doc.get("dst", "any"), f"{source}.dst")
    sport = _ports(doc.get("sport", "any"), f"{source}.sport")
    dport = _ports(doc.get("dport", "any"), f"{source}.dport")
    payload = _payload_from_value(doc.get("payload"), f"{source}.payload")
    threshold = _threshold_from_value(
        doc.get("threshold"), f"{source}.threshold")
    ttl = require_int(
        doc.get("ttl_seconds", 3600), f"{source}.ttl_seconds",
        1, MAX_SECONDS)
    tag = _validate_tag(doc.get("tag", ""), f"{source}.tag")
    return Rule(
        sid=sid, rev=rev, action=action, msg=msg, proto=proto,
        src=src, dst=dst, sport=sport, dport=dport,
        payload=payload, threshold=threshold, ttl_seconds=ttl,
        tag=tag, source=source,
    )


def _strip_quotes(text, context):
    text = text.strip()
    if len(text) < 2 or not (text[0] == text[-1] == '"'):
        raise ValidationError(f"{context} must be a quoted string")
    body = text[1:-1]
    result = []
    index = 0
    while index < len(body):
        char = body[index]
        if char == "\\" and index + 1 < len(body):
            result.append(body[index + 1])
            index += 2
            continue
        result.append(char)
        index += 1
    return "".join(result)


def _decode_content(text, context):
    data = bytearray()
    index = 0
    while index < len(text):
        char = text[index]
        if char == "|":
            end = text.find("|", index + 1)
            if end < 0:
                raise ValidationError(f"{context} has an unterminated hex block")
            block = text[index + 1:end].replace(" ", "")
            if not block or len(block) % 2 != 0:
                raise ValidationError(f"{context} has an invalid hex block")
            try:
                data.extend(bytes.fromhex(block))
            except ValueError as exc:
                raise ValidationError(f"{context} has invalid hex bytes") from exc
            index = end + 1
            continue
        if char == "\\" and index + 1 < len(text):
            data.extend(text[index + 1].encode("latin-1"))
            index += 2
            continue
        data.extend(char.encode("utf-8"))
        index += 1
    if not data:
        raise ValidationError(f"{context} content must not be empty")
    if len(data) > MAX_PAYLOAD:
        raise ValidationError(f"{context} content is too long")
    return bytes(data)


def _split_options(text, context):
    options = []
    current = []
    quoted = False
    escaped = False
    for char in text:
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == "\\":
            current.append(char)
            escaped = True
            continue
        if char == '"':
            quoted = not quoted
            current.append(char)
            continue
        if char == ";" and not quoted:
            item = "".join(current).strip()
            if item:
                options.append(item)
            current = []
            continue
        current.append(char)
    if quoted:
        raise ValidationError(f"{context} has an unterminated quoted string")
    item = "".join(current).strip()
    if item:
        options.append(item)
    return options


def _parse_snort_address(token, context):
    if token == "any":
        return ()
    if token.startswith("[") and token.endswith("]"):
        values = [item.strip() for item in token[1:-1].split(",") if item.strip()]
        if not values:
            return ()
        return tuple(
            normalize_network(item, f"{context}[{index}]")
            for index, item in enumerate(values)
        )
    return (normalize_network(token, context),)


def _parse_snort_ports(token, context):
    if token == "any":
        return ()
    if token.startswith("[") and token.endswith("]"):
        values = [item.strip() for item in token[1:-1].split(",") if item.strip()]
        return _ports(values, context)
    return _ports(token, context)


def _parse_snort_threshold(value, context):
    parts = [item.strip() for item in value.split(",") if item.strip()]
    data = {}
    for part in parts:
        if " " in part:
            key, raw = part.split(None, 1)
        elif ":" in part:
            key, raw = part.split(":", 1)
        else:
            raise ValidationError(f"{context} has an invalid threshold item: {part}")
        data[key.strip()] = raw.strip()
    if data.get("type", "limit") != "limit":
        raise ValidationError(f"{context} only supports threshold type limit")
    track = data.get("track")
    if track is None:
        raise ValidationError(f"{context} is missing track")
    try:
        count = int(data.get("count", ""))
        seconds = int(data.get("seconds", ""))
    except ValueError as exc:
        raise ValidationError(f"{context} count and seconds must be integers") from exc
    return {
        "track": track,
        "count": count,
        "seconds": seconds,
    }


def parse_snort_rule(line, source):
    match = SNORT_RULE.match(line)
    if not match:
        raise ValidationError(f"{source}: unsupported Snort rule syntax")
    action = _validate_action(match.group("action"), f"{source}.action")
    proto = _validate_proto(match.group("proto"), f"{source}.proto")
    src = _parse_snort_address(match.group("src"), f"{source}.src")
    dst = _parse_snort_address(match.group("dst"), f"{source}.dst")
    sport = _parse_snort_ports(match.group("sport"), f"{source}.sport")
    dport = _parse_snort_ports(match.group("dport"), f"{source}.dport")

    sid = None
    rev = 1
    msg = ""
    payload = None
    payload_data = None
    nocase = False
    offset = 0
    depth = 0
    threshold = None
    ttl = 3600
    tag = ""
    seen_options = set()

    for option in _split_options(match.group("options"), source):
        if option == "nocase":
            if "nocase" in seen_options:
                raise ValidationError(f"{source}: duplicate option: nocase")
            seen_options.add("nocase")
            nocase = True
            continue
        key, separator, raw = option.partition(":")
        key = key.strip()
        if not separator:
            raise ValidationError(f"{source}: unknown option: {option}")
        if key in seen_options:
            raise ValidationError(f"{source}: duplicate option: {key}")
        seen_options.add(key)
        raw = raw.strip()
        if key == "sid":
            try:
                sid = int(raw)
            except ValueError as exc:
                raise ValidationError(f"{source}: sid must be an integer") from exc
        elif key == "rev":
            try:
                rev = int(raw)
            except ValueError as exc:
                raise ValidationError(f"{source}: rev must be an integer") from exc
        elif key == "msg":
            msg = _strip_quotes(raw, f"{source}.msg")
        elif key == "content":
            if raw.startswith("!"):
                raise ValidationError(f"{source}: negated content is not supported")
            body = _strip_quotes(raw, f"{source}.content")
            payload_data = _decode_content(body, f"{source}.content")
        elif key == "offset":
            try:
                offset = int(raw)
            except ValueError as exc:
                raise ValidationError(f"{source}: offset must be an integer") from exc
        elif key == "depth":
            try:
                depth = int(raw)
            except ValueError as exc:
                raise ValidationError(f"{source}: depth must be an integer") from exc
        elif key == "threshold":
            threshold = _parse_snort_threshold(raw, f"{source}.threshold")
        elif key == "ttl":
            try:
                ttl = int(raw)
            except ValueError as exc:
                raise ValidationError(f"{source}: ttl must be an integer") from exc
        elif key == "tag":
            tag = _strip_quotes(raw, f"{source}.tag")
        else:
            raise ValidationError(f"{source}: unknown option: {key}")

    if sid is None:
        raise ValidationError(f"{source}: sid is required")
    _validate_sid(sid, f"{source}.sid")
    require_int(rev, f"{source}.rev", 1, SID_MAX)
    _validate_message(msg, f"{source}.msg")
    _validate_tag(tag, f"{source}.tag")
    if threshold is not None:
        threshold = _threshold_from_value(threshold, f"{source}.threshold")
    if payload_data is not None:
        if offset < 0 or offset > 65535:
            raise ValidationError(f"{source}: offset must be between 0 and 65535")
        if depth < 0 or depth > 65535:
            raise ValidationError(f"{source}: depth must be between 0 and 65535")
        if depth and depth < len(payload_data):
            raise ValidationError(f"{source}: depth must be >= content length")
        payload = Payload(payload_data, nocase, offset, depth)
    elif nocase or offset or depth:
        raise ValidationError(f"{source}: payload options require content")
    require_int(ttl, f"{source}.ttl_seconds", 1, MAX_SECONDS)

    return Rule(
        sid=sid, rev=rev, action=action, msg=msg, proto=proto,
        src=src, dst=dst, sport=sport, dport=dport,
        payload=payload, threshold=threshold, ttl_seconds=ttl,
        tag=tag, source=source,
    )


def parse_rule_file(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw_lines = handle.readlines()
    except OSError as exc:
        raise ValidationError(f"cannot read rule file {path}: {exc}") from exc
    rules = []
    pending = ""
    pending_line = 0
    for number, raw in enumerate(raw_lines, start=1):
        line = raw.rstrip("\n")
        if not pending:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            pending_line = number
        if line.rstrip().endswith("\\"):
            pending += line.rstrip()[:-1] + " "
            continue
        pending += line
        text = pending.strip()
        pending = ""
        if not text or text.startswith("#"):
            continue
        source = f"{path}:{pending_line}"
        rules.append(parse_snort_rule(text, source))
    if pending.strip():
        raise ValidationError(f"{path}:{pending_line}: unterminated rule")
    return rules


def resolve_rule_files(patterns, base_dir):
    result = []
    for pattern in patterns:
        if not isinstance(pattern, str) or not pattern:
            raise ValidationError("rule_files entries must be non-empty strings")
        expanded = pattern
        if not os.path.isabs(expanded):
            expanded = os.path.join(base_dir, expanded)
        matches = sorted(glob.glob(expanded))
        if not matches:
            raise ValidationError(f"rule_files pattern matched nothing: {pattern}")
        result.extend(matches)
    return result


def load_rules(rule_docs, rule_files, base_dir):
    rules = []
    for index, doc in enumerate(require_list(rule_docs, "rules")):
        rules.append(parse_structured_rule(doc, f"rules[{index}]"))
    for path in resolve_rule_files(rule_files, base_dir):
        rules.extend(parse_rule_file(path))
    seen = {}
    for rule in rules:
        if rule.sid in seen:
            raise ValidationError(
                f"duplicate sid {rule.sid}: {seen[rule.sid]} and {rule.source}")
        seen[rule.sid] = rule.source
    rules.sort(key=lambda item: (item.sid, item.rev))
    return rules


def compile_rules(rules):
    return [rule.engine_dict() for rule in rules]


def load_compiled_rules(path):
    import json

    try:
        with open(path, "r", encoding="utf-8") as handle:
            doc = json.load(handle)
    except (OSError, ValueError):
        return []
    if not isinstance(doc, dict):
        return []
    rules = doc.get("rules")
    return rules if isinstance(rules, list) else []
