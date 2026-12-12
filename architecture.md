# Ravelin Architecture

## Overview

Ravelin is a personal opsec firewall and honeypot for Linux. It pairs a
mandatory nftables default-deny boundary with a Snort-style NFQUEUE
inspection engine and a Python control plane (“Snorpy”) that compiles policy,
validates rules, runs the decoy listeners, correlates events, and owns
TTL-bound blocking.

Target distributions: Fedora (primary), Debian/Ubuntu, Arch.

## Design principles

- Default deny. Only explicitly allowed traffic is accepted.
- Fail-safe. The nftables table is the security boundary, never the
  inspection engine. A missing, stopped, or degraded engine must not weaken
  default-deny.
- One writer. Snorpy is the only component that writes `table inet ravelin`.
- Fail closed on invalid input. Incomplete or invalid policy never replaces a
  live table.
- Isolation. The honeypot never reaches production; it logs and cannot pivot.
- Portability. No distro-specific runtime assumptions. Setup scripts exist
  for Fedora, Debian/Ubuntu, and Arch.
- Standard library Python plus PyYAML and the `nft` CLI. No cloud calls, no
  telemetry, no LLMs.

## Code style: comments

The old absolute no-comments rule is relaxed. Purposeful comments and
docstrings are allowed when they explain a security invariant, a schema, a
non-obvious protocol detail, or why an apparently redundant rule exists.
Comments must stay true to the code.

Still prohibited:

- Decorative separators and banners.
- Commented-out code.
- Comments that merely restate the next line.
- Stale TODOs.

Documentation lives in this file, `README.md`, and module docstrings. The
code must remain the source of truth.

## Components

### Snorpy — `python/snorpy/`

The Python control plane is split into focused modules:

| Module | Responsibility |
|---|---|
| `schema.py` | Strict policy validation, v1 migration, defaults, dataclasses, runtime and fingerprint documents. |
| `rules.py` | Structured rule validation, constrained Snort-style `.rules` parser, SID uniqueness, engine JSON compilation. |
| `nft.py` | Two-chain ruleset builder, named denylist sets, panic ruleset, JSON canonicalization, incremental set sync and atomic batch apply. |
| `sync.py` | File locking, target construction, kernel diffing, non-mutating `diff` preview, idempotent apply, atomic output writes, panic fallback. |
| `denylist.py` | Versioned denylist document, `max_entries` cap with deterministic eviction, legacy migration, atomic writes. |
| `correlate.py` | Tails honeypot and alert logs, enforces `min_hits`/`require_established`/UDP thresholds, `/24`/`/64` dampening, repeat-offender cooldowns, owns TTL blocks, triggers in-process applies. |
| `honeypot.py` | Standard-library asyncio decoy listener with active-listener collision guard and bounded read-only banner profiles. |
| `preflight.py` | Checks listening socket collisions and conflicting firewall/NAT managers (`firewalld`, `ufw`, Docker). |
| `cli.py` | `apply` (`--revert-after`), `validate`, `diff`, `preflight`, `confirm`, `rollback`, `honeypot`, and `correlate` subcommands. |

Thin wrappers keep operator ergonomics stable:

- `python/apply_rules.py`
- `python/honeypot.py`
- `python/autoblock.py`
- `python/validate.py`

### Firewall layout — two input base chains

The critical invariant is that the NFQUEUE step cannot override default-deny.
Ravelin therefore uses two input base chains:

| Chain | Hook | Priority | Policy | Contents |
|---|---|---|---|---|
| `inspect` | input | `-10` | `accept` | Optional `queue num <n> bypass`. |
| `input` | input | `0` | `drop` | denylist drops, established/related, loopback, ICMP, DHCPv6, TCP/UDP allow ports. |
| `forward` | forward | `0` | `drop` | Always dropped. |
| `output` | output | `0` | `accept` | Host egress. |

A packet first reaches `inspect`. The engine returns `ACCEPT` to continue to
the real filter chain, or `DROP` for a `drop`/`block` rule. There is no
engine verdict that accepts a packet past the default-deny chain.

The queue uses `bypass`. If the engine stops, the kernel skips `inspect` and
continues to `input`; the firewall remains enforced.

### C engine — `c-engine/`

The engine binds a configurable NFQUEUE number, parses IPv4/IPv6 (including
common IPv6 extension headers), extracts transport ports and payload, and
evaluates the compiled SID rules. It reloads rules on `SIGHUP` and emits one
JSON object per line to an append-only alert file or stdout.

Engine rules support:

- Actions: `alert`, `drop`, `block`, `honeypot-tag`.
- Protocol: `tcp`, `udp`, `icmp`, `any`.
- Source/destination CIDRs and port ranges.
- Payload byte patterns (`payload` or multi-clause `contents`) with `nocase`,
  `offset`, `depth`, and relative `distance`/`within` offsets, plus optional
  PCRE2 regex matching when built with `libpcre2-8`.
- Thresholds tracked by source or destination within a time window.
- A TTL hint for `block` rules consumed by the correlator.

`alert` and `honeypot-tag` never drop. `drop` and `block` request `DROP`.
Absent a match, the engine returns `ACCEPT`, which means “continue to the
filter chain,” not “allow.”

### Go supervisor — `cmd/ravelin/`

The daemon:

- Reads the validated `/run/ravelin/runtime.json` produced by Snorpy.
- Starts and supervises the engine, honeypot, and correlator according to
  that document.
- Restarts crashed children with exponential backoff.
- Watches `rules.json` and `runtime.json` with fsnotify; rules changes
  SIGHUP the engine, runtime changes restart only the components whose
  configuration changed.
- Runs a watchdog that re-applies policy if the kernel table is missing or no
  longer default-deny.
- Exposes HTTP on `127.0.0.1:9191` by default with a Host-header guard.

The Go daemon parses no YAML. Snorpy is the schema authority.

### systemd units

`ravelin.service` validates and applies policy in `ExecStartPre`, then starts
the daemon with the validated runtime path. `ravelin-honeypot.service` is an
optional standalone honeypot for setups that do not use the supervisor.

## Policy schema v2

`/etc/ravelin/policy.yaml` is the single source of truth. Version 1 files are
migrated in memory; unknown keys are rejected in both versions.

```yaml
version: 2
default_policy: drop
allow:
  inbound_tcp: [22, 80, 443]
  inbound_udp: []
  icmp: true
  dhcpv6: true
inline_drop: []
engine:
  enabled: true
  queue_num: 100
  queue_bypass: true
  max_queue_len: 4096
honeypot:
  enabled: true
  bind: 0.0.0.0
  ports: [2222]
  banner: "SSH-2.0-OpenSSH_9.3"
  read_timeout_ms: 2000
  max_read_bytes: 512
  rate_limit_count: 10
  rate_limit_window_seconds: 60
  open_firewall: true
autoblock:
  enabled: false
  ttl_seconds: 3600
  max_entries: 10000
  dry_run: false
  allowlist: []
  sources: [honeypot, alerts]
  block_on_honeypot_tag: false
  min_hits: 1
  hit_window_seconds: 60
  require_established: true
  udp_min_hits: 3
  udp_window_seconds: 60
paths:
  runtime_dir: /run/ravelin
  rules: /run/ravelin/rules.json
  runtime: /run/ravelin/runtime.json
  denylist: /run/ravelin/denylist.json
  fingerprint: /run/ravelin/.last-applied-fingerprint
  lock: /run/ravelin/apply.lock
  alerts: /var/log/ravelin/alerts.jsonl
  honeypot: /var/log/ravelin/honeypot.jsonl
  blocks: /var/log/ravelin/blocks.jsonl
rule_files: []
rules: []
watchdog_seconds: 30
```

`default_policy` must be `drop`. `engine.queue_bypass` must be `true` when
the engine is enabled. Honeypot ports are added to the TCP allow set when
`honeypot.enabled` and `honeypot.open_firewall` are both true.

Paths are all absolute and distinct. Every path, port, queue number, and log
location can be overridden by policy or by CLI flags on the `snorpy`
subcommands.

## Rule schema

Structured rules in `policy.yaml`:

```yaml
rules:
  - sid: 1000001
    rev: 1
    action: alert
    msg: "SSH banner on decoy"
    proto: tcp
    src: any
    dst: any
    sport: any
    dport: 2222
    payload:
      pattern: "SSH-"
      encoding: ascii
      nocase: false
      offset: 0
      depth: 64
    threshold:
      track: by_src
      count: 20
      seconds: 60
    ttl_seconds: 3600
    tag: ssh-decoy
```

Rules may also live in constrained Snort-style files listed by `rule_files`:

```text
alert tcp any any -> any 2222 (sid:2000001; rev:1; msg:"SSH banner"; \
  content:"SSH-"; depth:64; \
  threshold:type limit, track by_src, count 20, seconds 60;)
block tcp any any -> any 23 (sid:2000002; ttl:600;)
alert tcp any any -> any 80 (sid:2000003; content:"|47 45 54 20|"; nocase;)
```

Supported options: `sid`, `rev`, `msg`, `content`, `nocase`, `offset`,
`depth`, `distance`, `within`, `pcre` (when built with PCRE2), `threshold`,
`ttl`, `tag`. Negated content and unsupported Snort options are rejected, and
`pcre` fails validation when `ravelin-engine` lacks PCRE2 support. Duplicate
SIDs across all sources fail validation.

Compiled engine JSON:

```json
{
  "schema_version": 2,
  "rules": [
    {
      "sid": 1000001,
      "rev": 1,
      "action": "alert",
      "msg": "SSH banner on decoy",
      "proto": "tcp",
      "src": [],
      "dst": [],
      "sport": [],
      "dport": [[2222, 2222]],
      "payload": {"hex": "5353482d", "nocase": false, "offset": 0, "depth": 64},
      "threshold": {"track": "by_src", "count": 20, "seconds": 60},
      "ttl_seconds": 3600,
      "tag": "ssh-decoy"
    }
  ]
}
```

Empty address and port lists mean “any.” A port may be an integer, a range
string such as `"1024:65535"`, or a list of either; ranges are merged before
compilation.

## Data flow

### Boot

1. systemd creates `/run/ravelin`.
2. `apply_rules.py` validates and compiles the policy, then acquires
   `/run/ravelin/apply.lock`, builds the target, compares it with the
   canonical kernel state and fingerprint, and applies an atomic nft batch
   when needed. On a fresh boot the table is missing, so it applies.
3. Snorpy writes `rules.json`, `runtime.json`, and the fingerprint
   atomically.
4. The daemon reads `runtime.json` and starts the configured children.

### Reload

`POST /policy/validate` compiles the policy and returns the validation
report. `POST /policy/reload` validates, applies, and reconciles supervised
children. Editing files directly is also supported: the daemon watches
the directories containing `rules.json` and `runtime.json`.

`autoblock.py` and any manual `apply_rules.py` call share the same lock, so
concurrent applies coalesce instead of racing.

### Honeypot event

The honeypot appends a JSON line to its log. The correlator tails the file,
skips loopback/RFC1918/link-local/ULA sources and the configured allowlist,
adds a TTL entry to `denylist.json`, writes a `block` event to `blocks.jsonl`,
and triggers an apply. The next ruleset drops the source in the `input`
chain before established and allow rules, so the block also cuts live flows.

### Alert event

The engine appends a JSON alert. When a rule has a `block` action, or when
`block_on_honeypot_tag` is enabled for `honeypot-tag`, the correlator adds the
source with the rule’s TTL. Other alerts are recorded only.

## Failure behavior

- Invalid policy and the table exists: Snorpy returns non-zero and leaves the
  kernel table untouched.
- Invalid policy and the table is missing: Snorpy installs a minimal panic
  table (loopback and established/related only) and returns non-zero.
- Missing table while the daemon runs: the watchdog re-applies.
- Table present but not default-deny: the watchdog re-applies.
- Engine stopped: the `bypass` queue sends traffic directly to `input`;
  default-deny remains.
- Engine cannot parse its rules file: it runs with an empty rule set and
  accepts at the inspection layer; the firewall still filters.
- Correlator write failure: the previous denylist is left intact and the
  event log records the error.

## Contracts

These are the inter-layer contracts. Change them only with a documented
decision in the pull request that changes them.

1. `/etc/ravelin/policy.yaml` is the single source of truth for policy and
   rules.
2. `table inet ravelin` is the only table Ravelin may write, and its `input`
   and `forward` chains are always `drop`.
3. `inspect` is an input base chain at priority `-10` with policy `accept`
   and is the only chain containing the NFQUEUE rule.
4. `input` is an input base chain at priority `0` with policy `drop`.
5. The queue rule uses `bypass`.
6. Snorpy writes `rules.json`, `runtime.json`, and the denylist atomically.
7. The Go daemon reads `runtime.json` and does not parse YAML.
8. The engine reads `rules.json` on start and `SIGHUP`, and emits JSONL
   alerts.
9. The honeypot logs JSONL to its configured path.
10. The API binds a configurable loopback address and rejects unknown Host
    headers.

## HTTP API

The default listen address is `127.0.0.1:9191`; pass `--listen` to change it
(or `--listen none` with `--unix-socket`). Optional `--unix-socket` binds a
`0600` Unix domain socket, and `--auth-token`, `--auth-token-file`, or
`RAVELIN_API_TOKEN` enforces `Authorization: Bearer` on mutating endpoints.
The daemon also parameterizes `--config`, `--runtime`, `--engine`, `--python`,
`--python-bin`, and `--nft`.
The Host guard compares against the configured address and treats
`localhost`, `127.0.0.1`, and `::1` as equivalent loopback hosts.

`GET /health` returns:

```json
{
  "ok": true,
  "kernel_table": "present",
  "default_deny": true,
  "engine_enabled": true,
  "engine":    {"running": true,  "pid": 1234, "restarts": 0, "last_exit": null},
  "honeypot_enabled": true,
  "honeypot":  {"running": true,  "pid": 1235, "restarts": 0, "last_exit": null},
  "autoblock_enabled": false,
  "autoblock": {"running": false, "pid": 0,    "restarts": 0, "last_exit": null}
}
```

`ok` is true only when the kernel table exists, both `input` and `forward`
are default-deny, and every enabled child is running. Disabled children do
not make health fail.

Other endpoints:

- `GET /metrics` (JSON counters or Prometheus text via `?format=prometheus`)
- `POST /policy/validate`
- `POST /policy/reload` (optional `?safe=true&confirm_timeout=<sec>`)
- `POST /policy/confirm`
- `POST /policy/rollback`
- `POST /rules/reload` (compatibility alias)
- `POST /honeypot/restart`

## Testing

- `python3 -m unittest discover -s tests -v` covers schema validation, rule
  parsing (including property/fuzz tests), ruleset shape, idempotent apply,
  incremental named-set sync, `diff` previews, kernel drift, panic fallback,
  denylist behavior, anti-spoofing correlation, and log rotation.
- `make all`, `make -C c-engine test`, `make -C c-engine fuzz-smoke`,
  `go test -count=1 ./...`, `go vet ./...`, and `bash -n scripts/*.sh`
  cover the compiled artifacts, C/libFuzzer harnesses, and scripts.
- `sudo scripts/smoke_test.sh` is the root-only end-to-end check. It applies
  policy, verifies the two-chain layout, rejects an invalid policy, checks
  idempotency, exercises the API (including `/metrics`), the honeypot,
  watchdog restoration, engine restart, and Host-header rejection. It tracks
  explicit process groups and PIDs; it does not use `pkill -f`.
