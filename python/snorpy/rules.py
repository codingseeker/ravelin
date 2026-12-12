import glob
import json
import os
import re
import shutil
import subprocess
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
MAX_CONTENTS = 16
MAX_PCRE = 1024
MAX_MESSAGE = 512
MAX_TAG = 128
MAX_SECONDS = 366 * 24 * 60 * 60

RULE_KEYS = {
    "sid", "rev", "action", "msg", "proto", "src", "dst", "sport",
    "dport", "payload", "contents", "pcre", "threshold", "ttl_seconds", "tag",
}
PAYLOAD_KEYS = {
    "pattern", "encoding", "nocase", "offset", "depth", "distance", "within",
}
PCRE_KEYS = {"pattern", "flags", "nocase", "dotall", "multiline"}
THRESHOLD_KEYS = {"track", "count", "seconds"}

SNORT_RULE = re.compile(
    r"^(?P<action>alert|drop|block|honeypot-tag)\s+"
    r"(?P<proto>tcp|udp|icmp|any)\s+"
    r"(?P<src>\[[^\]]+\]|\S+)\s+(?P<sport>\[[^\]]+\]|\S+)\s+->\s+"
    r"(?P<dst>\[[^\]]+\]|\S+)\s+(?P<dport>\[[^\]]+\]|\S+)\s*"
    r"\((?P<options>.*)\)\s*$"
)


def is_pcre2_available():
    """Return True when the local ravelin-engine binary supports PCRE2."""
    override = os.environ.get("RAVELIN_PCRE2")
    if override == "1":
        return True
    if override == "0":
        return False
    repo_bin = os.path.abspath(os.path.join(
        os.path.dirname(__file__), "..", "..", "bin", "ravelin-engine"))
    candidates = [
        "/opt/ravelin/bin/ravelin-engine",
        repo_bin,
        shutil.which("ravelin-engine"),
    ]
    for path in candidates:
        if not path or not os.path.isfile(path) or not os.access(path, os.X_OK):
            continue
        try:
            proc = subprocess.run(
                [path, "--features"],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode == 0:
            try:
                info = json.loads(proc.stdout)
                if isinstance(info, dict) and isinstance(info.get("pcre2"), bool):
                    return info["pcre2"]
            except ValueError:
                pass
    try:
        probe = subprocess.run(
            ["pkg-config", "--exists", "libpcre2-8"],
            capture_output=True,
            timeout=2,
            check=False,
        )
        return probe.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@dataclass(frozen=True)
class Payload:
    data: bytes
    nocase: bool = False
    offset: int = 0
    depth: int = 0
    distance: Optional[int] = None
    within: Optional[int] = None

    def engine_dict(self):
        return {
            "hex": self.data.hex(),
            "nocase": self.nocase,
            "offset": self.offset,
            "depth": self.depth,
            "distance": self.distance,
            "within": self.within,
        }


@dataclass(frozen=True)
class PcrePattern:
    pattern: str
    nocase: bool = False
    dotall: bool = False
    multiline: bool = False

    def engine_dict(self):
        return {
            "pattern": self.pattern,
            "nocase": self.nocase,
            "dotall": self.dotall,
            "multiline": self.multiline,
        }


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
    contents: Tuple[Payload, ...]
    threshold: Optional[Threshold]
    ttl_seconds: int
    tag: str
    source: str
    pcre: Optional[PcrePattern] = None

    @property
    def payload(self) -> Optional[Payload]:
        return self.contents[0] if self.contents else None

    def engine_dict(self):
        payload = None
        if (len(self.contents) == 1
                and self.contents[0].distance is None
                and self.contents[0].within is None):
            first = self.contents[0]
            payload = {
                "hex": first.data.hex(),
                "nocase": first.nocase,
                "offset": first.offset,
                "depth": first.depth,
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
            "contents": [item.engine_dict() for item in self.contents],
            "pcre": self.pcre.engine_dict() if self.pcre is not None else None,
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


def _payload_from_mapping(value, context, allow_relative=False):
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
    distance = value.get("distance")
    if distance is not None:
        if not allow_relative:
            raise ValidationError(
                f"{context}.distance requires a prior content clause")
        require_int(distance, f"{context}.distance", -65535, 65535)
    within = value.get("within")
    if within is not None:
        if not allow_relative:
            raise ValidationError(
                f"{context}.within requires a prior content clause")
        require_int(within, f"{context}.within", 1, 65535)
        if within < len(data):
            raise ValidationError(f"{context}.within must be >= pattern length")
    if (offset > 0 or depth > 0) and (distance is not None or within is not None):
        raise ValidationError(
            f"{context} cannot mix offset/depth with distance/within")
    return Payload(
        data=data, nocase=nocase, offset=offset, depth=depth,
        distance=distance, within=within,
    )


def _payload_from_value(value, context, allow_relative=False):
    if value is None:
        return None
    if isinstance(value, str):
        return _payload_from_mapping(
            {"pattern": value}, context, allow_relative=allow_relative)
    return _payload_from_mapping(value, context, allow_relative=allow_relative)


def _contents_from_doc(doc, source):
    has_payload = doc.get("payload") is not None
    has_contents = doc.get("contents") is not None
    if has_payload and has_contents:
        raise ValidationError(
            f"{source} cannot specify both payload and contents")
    if has_contents:
        items = require_list(doc["contents"], f"{source}.contents")
        if len(items) > MAX_CONTENTS:
            raise ValidationError(
                f"{source}.contents must have at most {MAX_CONTENTS} items")
        result = []
        for index, item in enumerate(items):
            if item is None:
                raise ValidationError(
                    f"{source}.contents[{index}] must not be null")
            result.append(_payload_from_value(
                item, f"{source}.contents[{index}]", allow_relative=index > 0))
        return tuple(result)
    if has_payload:
        return (_payload_from_value(doc["payload"], f"{source}.payload"),)
    return ()


def _parse_pcre_flags(flags_str, context):
    nocase = False
    dotall = False
    multiline = False
    for ch in flags_str:
        if ch == "i":
            nocase = True
        elif ch == "s":
            dotall = True
        elif ch == "m":
            multiline = True
        else:
            raise ValidationError(f"{context} has unsupported pcre flag: {ch}")
    return nocase, dotall, multiline


def _parse_pcre_literal(text, context):
    if not text.startswith("/") or len(text) < 2:
        raise ValidationError(f"{context} must use /pattern/flags syntax")
    escaped = False
    end = -1
    for idx in range(1, len(text)):
        ch = text[idx]
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "/":
            end = idx
            break
    if end < 1:
        raise ValidationError(f"{context} must be terminated with '/'")
    pattern = text[1:end]
    flags = text[end + 1:]
    if not pattern:
        raise ValidationError(f"{context} pattern must not be empty")
    if len(pattern.encode("utf-8")) > MAX_PCRE:
        raise ValidationError(
            f"{context} pattern must be at most {MAX_PCRE} bytes")
    nocase, dotall, multiline = _parse_pcre_flags(flags, context)
    return PcrePattern(
        pattern=pattern, nocase=nocase, dotall=dotall, multiline=multiline)


def _pcre_from_value(value, context, pcre2_enabled):
    if value is None:
        return None
    enabled = is_pcre2_available() if pcre2_enabled is None else pcre2_enabled
    if not enabled:
        raise ValidationError(
            f"{context}: pcre matching is disabled because ravelin-engine "
            "was built without PCRE2 support")
    if isinstance(value, str):
        if value.startswith("/"):
            return _parse_pcre_literal(value, context)
        if not value or len(value.encode("utf-8")) > MAX_PCRE:
            raise ValidationError(
                f"{context} pattern must be 1..{MAX_PCRE} bytes")
        return PcrePattern(pattern=value)
    require_mapping(value, context)
    reject_unknown(value, PCRE_KEYS, context)
    pattern = value.get("pattern")
    if not isinstance(pattern, str) or not pattern:
        raise ValidationError(f"{context}.pattern must be a non-empty string")
    if len(pattern.encode("utf-8")) > MAX_PCRE:
        raise ValidationError(
            f"{context}.pattern must be at most {MAX_PCRE} bytes")
    nocase = require_bool(value.get("nocase", False), f"{context}.nocase")
    dotall = require_bool(value.get("dotall", False), f"{context}.dotall")
    multiline = require_bool(
        value.get("multiline", False), f"{context}.multiline")
    flags = value.get("flags")
    if flags is not None:
        if not isinstance(flags, str):
            raise ValidationError(f"{context}.flags must be a string")
        f_nocase, f_dotall, f_multiline = _parse_pcre_flags(
            flags, f"{context}.flags")
        nocase = nocase or f_nocase
        dotall = dotall or f_dotall
        multiline = multiline or f_multiline
    return PcrePattern(
        pattern=pattern, nocase=nocase, dotall=dotall, multiline=multiline)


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


def parse_structured_rule(doc, source="<policy>", pcre2_enabled=None):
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
    contents = _contents_from_doc(doc, source)
    pcre = _pcre_from_value(doc.get("pcre"), f"{source}.pcre", pcre2_enabled)
    threshold = _threshold_from_value(
        doc.get("threshold"), f"{source}.threshold")
    ttl = require_int(
        doc.get("ttl_seconds", 3600), f"{source}.ttl_seconds",
        1, MAX_SECONDS)
    tag = _validate_tag(doc.get("tag", ""), f"{source}.tag")
    return Rule(
        sid=sid, rev=rev, action=action, msg=msg, proto=proto,
        src=src, dst=dst, sport=sport, dport=dport,
        contents=contents, threshold=threshold, ttl_seconds=ttl,
        tag=tag, source=source, pcre=pcre,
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


def parse_snort_rule(line, source, pcre2_enabled=None):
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
    clauses = []
    pcre = None
    threshold = None
    ttl = 3600
    tag = ""
    seen_rule_options = set()
    content_modifiers = {"nocase", "offset", "depth", "distance", "within"}

    for option in _split_options(match.group("options"), source):
        if option == "nocase":
            if not clauses:
                raise ValidationError(
                    f"{source}: nocase requires a preceding content option")
            if "nocase" in clauses[-1]["seen"]:
                raise ValidationError(
                    f"{source}: duplicate option on content: nocase")
            clauses[-1]["seen"].add("nocase")
            clauses[-1]["nocase"] = True
            continue
        key, separator, raw = option.partition(":")
        key = key.strip()
        if not separator:
            raise ValidationError(f"{source}: unknown option: {option}")
        raw = raw.strip()
        if key == "content":
            if raw.startswith("!"):
                raise ValidationError(f"{source}: negated content is not supported")
            body = _strip_quotes(raw, f"{source}.content")
            data = _decode_content(body, f"{source}.content")
            if len(clauses) >= MAX_CONTENTS:
                raise ValidationError(
                    f"{source}: at most {MAX_CONTENTS} content clauses supported")
            clauses.append({
                "data": data,
                "nocase": False,
                "offset": 0,
                "depth": 0,
                "distance": None,
                "within": None,
                "seen": set(),
            })
            continue
        if key in content_modifiers:
            if not clauses:
                raise ValidationError(
                    f"{source}: {key} requires a preceding content option")
            current = clauses[-1]
            if key in current["seen"]:
                raise ValidationError(
                    f"{source}: duplicate option on content: {key}")
            current["seen"].add(key)
            try:
                val = int(raw)
            except ValueError as exc:
                raise ValidationError(
                    f"{source}: {key} must be an integer") from exc
            if key in ("distance", "within") and len(clauses) == 1:
                raise ValidationError(
                    f"{source}: {key} requires a prior content clause")
            current[key] = val
            continue
        if key in seen_rule_options:
            raise ValidationError(f"{source}: duplicate option: {key}")
        seen_rule_options.add(key)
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
        elif key == "pcre":
            body = _strip_quotes(raw, f"{source}.pcre")
            pcre = _pcre_from_value(body, f"{source}.pcre", pcre2_enabled)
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
    built_contents = []
    for index, clause in enumerate(clauses):
        data = clause["data"]
        offset = clause["offset"]
        depth = clause["depth"]
        distance = clause["distance"]
        within = clause["within"]
        if offset < 0 or offset > 65535:
            raise ValidationError(f"{source}: offset must be between 0 and 65535")
        if depth < 0 or depth > 65535:
            raise ValidationError(f"{source}: depth must be between 0 and 65535")
        if depth and depth < len(data):
            raise ValidationError(f"{source}: depth must be >= content length")
        if distance is not None and (distance < -65535 or distance > 65535):
            raise ValidationError(
                f"{source}: distance must be between -65535 and 65535")
        if within is not None:
            if within < 1 or within > 65535:
                raise ValidationError(
                    f"{source}: within must be between 1 and 65535")
            if within < len(data):
                raise ValidationError(
                    f"{source}: within must be >= content length")
        if (offset > 0 or depth > 0) and (distance is not None or within is not None):
            raise ValidationError(
                f"{source}: content[{index}] cannot mix offset/depth with distance/within")
        built_contents.append(Payload(
            data=data,
            nocase=clause["nocase"],
            offset=offset,
            depth=depth,
            distance=distance,
            within=within,
        ))
    require_int(ttl, f"{source}.ttl_seconds", 1, MAX_SECONDS)

    return Rule(
        sid=sid, rev=rev, action=action, msg=msg, proto=proto,
        src=src, dst=dst, sport=sport, dport=dport,
        contents=tuple(built_contents), threshold=threshold, ttl_seconds=ttl,
        tag=tag, source=source, pcre=pcre,
    )


def parse_rule_file(path, pcre2_enabled=None):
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
        rules.append(parse_snort_rule(text, source, pcre2_enabled=pcre2_enabled))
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


def load_rules(rule_docs, rule_files, base_dir, pcre2_enabled=None):
    rules = []
    for index, doc in enumerate(require_list(rule_docs, "rules")):
        rules.append(parse_structured_rule(
            doc, f"rules[{index}]", pcre2_enabled=pcre2_enabled))
    for path in resolve_rule_files(rule_files, base_dir):
        rules.extend(parse_rule_file(path, pcre2_enabled=pcre2_enabled))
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
