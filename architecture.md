# Ravelin Architecture

## Overview

Ravelin is a personal opsec firewall and honeypot for Linux. It combines a
kernel-level default-deny packet filter (nftables) with an isolated decoy
service to detect and log attackers. An optional NFQUEUE data plane allows
inline packet inspection by a C engine.

Target distributions: Fedora (primary), Debian/Ubuntu, Arch.

## Design principles

- Default deny. Only explicitly allowed traffic is accepted.
- Fail-safe. If the C engine dies, the static nftables table remains the
  security boundary. The queue rule uses `bypass` so the host is not bricked.
- Isolation. The honeypot never reaches production; it logs and cannot pivot.
- Portability. No distro-specific runtime assumptions. Setup scripts exist
  for Fedora, Debian/Ubuntu, and Arch.
- Standard library only. Python components (apply_rules.py, honeypot.py) use
  only the standard library plus distro-provided python3-nftables.
- No telemetry, no LLMs, no cloud calls.

## Code style: NO-COMMENTS RULE

No comments or docstrings in any source file. Applies to:

- C: no `//` or `/* */`. Headers use `#pragma once`.
- Go: no `//` or `/* */`, no godoc comments.
- Python: no `#`, no `"""` or `'''` docstrings. Shebang is allowed.
- Shell: no `#` except shebang.
- YAML, Makefile, systemd units: no `#` or `;` comments.
- Markdown: prose only; no `<!-- -->` comments.

Allowed exceptions: shebangs, `#pragma once`, SPDX/license headers when
explicitly requested, and syntactically required tokens (preprocessor
directives, etc.).

Rationale: comments rot, drift from the code, and add noise to diffs.
Code should be self-documenting. Design intent lives in this file.

## Components

### python/apply_rules.py — the firewall table writer

The only component that writes nftables rules to the kernel. Reads
`/etc/ravelin/policy.yaml`, builds a ruleset for `table inet ravelin`,
flushes only that table, applies atomically, and writes
`/run/ravelin/rules.json` for downstream consumers.

Must never touch `table inet filter` or call `nft flush ruleset`.

### python/honeypot.py — decoy listener

Asyncio-based listener that sends a fake SSH banner, reads up to 512 bytes
of client input, and appends one JSON line per event to
`/var/log/ravelin/honeypot.jsonl`. No outbound network calls. No execution
of client input. Rate-limited per source IP.

Must run on an isolated host or VLAN with default-deny egress.

### c-engine — NFQUEUE data plane

Binds NFQUEUE 100. Reads `/run/ravelin/rules.json` on start and on SIGHUP.
For each packet, matches the inline denylist; first match DROPs, otherwise
ACCEPTs. Emits one JSON object per line to stdout.

The engine is a denylist. It is NOT the security boundary. The static
nftables table is.

### cmd/ravelin — supervisor and control API

Long-running Go daemon that:

- Starts and monitors the C engine and the Python honeypot as children.
- Restarts crashed children with exponential backoff.
- Watches `/run/ravelin/rules.json` with fsnotify and SIGHUPs the engine
  on change.
- Exposes HTTP on `127.0.0.1:9191` only.

### systemd units

`ravelin.service` runs the daemon with `ExecStartPre` invoking
`apply_rules.py`, so the firewall table exists before the daemon starts.
`ravelin-honeypot.service` is an optional standalone honeypot for setups
that do not use the supervisor.

## Data flow

### Boot

systemd starts `ravelin.service`. `ExecStartPre` runs `apply_rules.py`,
which flushes and applies `table inet ravelin`. The daemon starts, spawns
the engine and the honeypot, and begins watching `rules.json`.

### Rule reload

Operator or another system modifies `/etc/ravelin/policy.yaml` and calls
`POST /rules/reload` on the daemon. The daemon shells out to
`apply_rules.py`, which rewrites `rules.json`. fsnotify on the daemon
detects the change and SIGHUPs the engine.

### Honeypot event

An external host connects to the honeypot port. The honeypot writes one
JSON line to `/var/log/ravelin/honeypot.jsonl`. No other action is taken
in v1; notifications and auto-block are roadmap items.

## Contracts

These are frozen. Do not change without a documented decision in the PR
that changes them.

1. `/etc/ravelin/policy.yaml` is the single source of truth for allow rules.
2. `apply_rules.py` flushes only `table inet ravelin`.
3. The daemon watches `/run/ravelin/rules.json` and SIGHUPs the engine on
   change.
4. The engine reads `/run/ravelin/rules.json` on start and SIGHUP and binds
   NFQUEUE 100.
5. The daemon binds HTTP on `127.0.0.1:9191` only, with a Host-header guard
   rejecting any Host not in `{127.0.0.1:9191, localhost:9191}`.
6. The honeypot logs JSON lines to `/var/log/ravelin/honeypot.jsonl`.

## Health endpoint

`GET /health` returns:

```json
{
  "ok": true,
  "kernel_table": "present",
  "engine":   {"running": true,  "pid": 1234, "restarts": 0, "last_exit": null},
  "honeypot": {"running": true,  "pid": 1235, "restarts": 0, "last_exit": null}
}
