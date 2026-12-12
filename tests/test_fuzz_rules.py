import json
import pathlib
import random
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from snorpy.errors import ValidationError
from snorpy.rules import ACTIONS, PROTOCOLS, parse_snort_rule


def _rand_ipv4(rng):
    a = rng.randint(1, 223)
    b = rng.randint(0, 255)
    c = rng.randint(0, 255)
    d = rng.randint(0, 255)
    prefix = rng.choice([None, 8, 16, 24, 32])
    return f"{a}.{b}.{c}.{d}" if prefix is None else f"{a}.{b}.{c}.{d}/{prefix}"


def _rand_ipv6(rng):
    suffix = rng.randint(1, 0xFFFF)
    prefix = rng.choice([None, 32, 64, 128])
    addr = f"2001:db8::{suffix:x}"
    return addr if prefix is None else f"{addr}/{prefix}"


def _rand_addr(rng):
    choice = rng.randint(0, 4)
    if choice == 0:
        return "any"
    if choice == 1:
        return _rand_ipv4(rng)
    if choice == 2:
        return _rand_ipv6(rng)
    if choice == 3:
        return f"[{_rand_ipv4(rng)}, {_rand_ipv4(rng)}]"
    return f"[{_rand_ipv6(rng)}, {_rand_ipv4(rng)}]"


def _rand_port(rng):
    choice = rng.randint(0, 4)
    if choice == 0:
        return "any"
    if choice == 1:
        return str(rng.randint(1, 65535))
    if choice == 2:
        low = rng.randint(1, 60000)
        high = rng.randint(low, 65535)
        return f"{low}:{high}"
    p1 = rng.randint(1, 65535)
    p2 = rng.randint(1, 65535)
    return f"[{p1}, {p2}]"


def _rand_content_literal(rng):
    mode = rng.randint(0, 2)
    if mode == 0:
        alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_ /"
        body = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 16)))
        return body, len(body.encode("utf-8"))
    raw = bytes(rng.randint(0, 255) for _ in range(rng.randint(1, 8)))
    spaced = " ".join(f"{b:02x}" for b in raw)
    return f"|{spaced}|", len(raw)


def _generate_valid_rule(rng, sid):
    action = rng.choice(ACTIONS)
    proto = rng.choice(PROTOCOLS)
    src = _rand_addr(rng)
    dst = _rand_addr(rng)
    sport = _rand_port(rng)
    dport = _rand_port(rng)
    opts = [
        f"sid:{sid}",
        f"rev:{rng.randint(1, 10)}",
        f'msg:"fuzz rule {sid}"',
    ]
    clause_count = rng.randint(0, 3)
    for idx in range(clause_count):
        lit, byte_len = _rand_content_literal(rng)
        opts.append(f'content:"{lit}"')
        if rng.choice([True, False]):
            opts.append("nocase")
        if idx == 0 or rng.choice([True, False]):
            if rng.choice([True, False]):
                opts.append(f"offset:{rng.randint(0, 64)}")
            if rng.choice([True, False]):
                opts.append(f"depth:{byte_len + rng.randint(0, 64)}")
        else:
            if rng.choice([True, False]):
                opts.append(f"distance:{rng.randint(-8, 64)}")
            if rng.choice([True, False]):
                opts.append(f"within:{byte_len + rng.randint(0, 64)}")
    if rng.choice([True, False]):
        track = rng.choice(["by_src", "by_dst"])
        opts.append(
            f"threshold:type limit, track {track}, "
            f"count {rng.randint(1, 50)}, seconds {rng.randint(1, 300)}"
        )
    if rng.choice([True, False]):
        opts.append(f"ttl:{rng.randint(1, 86400)}")
    if rng.choice([True, False]):
        opts.append(f'tag:"tag-{sid}"')
    rng.shuffle(opts[:3])
    return f"{action} {proto} {src} {sport} -> {dst} {dport} ({'; '.join(opts)};)"


class RuleParserFuzzTests(unittest.TestCase):
    def test_valid_generated_snort_rules_roundtrip_to_json(self):
        rng = random.Random(0x52415645)
        for i in range(300):
            sid = 9000000 + i
            line = _generate_valid_rule(rng, sid)
            rule = parse_snort_rule(line, f"fuzz:{i}", pcre2_enabled=False)
            self.assertEqual(rule.sid, sid)
            encoded = json.dumps(rule.engine_dict())
            self.assertIn(str(sid), encoded)

    def test_mutated_and_random_inputs_only_raise_validation_error(self):
        rng = random.Random(0x534E4F52)
        seeds = [
            'alert tcp any any -> any 22 (sid:1; msg:"ok"; content:"SSH-";)',
            'drop udp [192.0.2.0/24, 198.51.100.0/24] 1024:65535 -> any [53, 5353] '
            '(sid:2; content:"|01 02|"; content:"ab"; distance:0; within:10;)',
            'block any any any -> any any (sid:3; threshold:type limit, track by_src, count 5, seconds 60; ttl:120;)',
        ]
        alphabet = (
            'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
            ' !@#$%^&*()-_=+[]{};:\'"\\|,.<>/?~`\n\t'
        )
        for i in range(600):
            base = rng.choice(seeds)
            chars = list(base)
            for _ in range(rng.randint(1, 6)):
                op = rng.randint(0, 2)
                if op == 0 and chars:
                    del chars[rng.randrange(len(chars))]
                elif op == 1:
                    pos = rng.randint(0, len(chars))
                    chars.insert(pos, rng.choice(alphabet))
                elif chars:
                    chars[rng.randrange(len(chars))] = rng.choice(alphabet)
            candidate = "".join(chars)
            try:
                parse_snort_rule(candidate, f"mut:{i}", pcre2_enabled=False)
            except ValidationError:
                pass

        for i in range(300):
            candidate = "".join(
                rng.choice(alphabet) for _ in range(rng.randint(0, 180))
            )
            try:
                parse_snort_rule(candidate, f"rand:{i}", pcre2_enabled=False)
            except ValidationError:
                pass


if __name__ == "__main__":
    unittest.main()
