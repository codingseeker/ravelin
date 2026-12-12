# Ravelin — decoy out front, deny by default behind.

Ravelin is a small, auditable opsec stack for a single Linux host: a
mandatory nftables default-deny wall, a Snort-style C inspection engine
behind NFQUEUE, a Python control plane (“Snorpy”) that compiles policy and
correlates events, a Go supervisor with a loopback-only HTTP API, and an
isolated Python honeypot. The honeypot is the decoy out front; the firewall
is the wall behind it. Every component runs under systemd, makes no cloud
calls, emits no telemetry, and leaves default-deny in force if inspection
degrades.

## Architecture

```text
inbound packets
      |
      v
nftables: table inet ravelin
      |
      +--> inspect  (input, prio -10, policy accept)
      |        |
      |        +--> NFQUEUE 100 bypass --> ravelin-engine (C)
      |                 ACCEPT = continue, DROP = block
      |
      +--> input    (input, prio 0, policy drop)
               denylist, established/related, loopback,
               ICMP, DHCPv6, allowed TCP/UDP ports

Snorpy (Python)  <-- policy.yaml + rules
      |
      +--> validate, compile rules.json, build/apply nft atomically
      +--> write runtime.json for the Go supervisor
      +--> tail honeypot/alerts, maintain denylist.json, re-apply
      |
ravelin-daemon (Go)
      |
      +--> reads runtime.json, supervises engine/honeypot/correlator
      +--> HTTP 127.0.0.1:9191: /health, /policy/validate, /policy/reload
      +--> watchdog: re-apply if the table is missing or not default-deny
```

## Two-chain firewall invariant

The inspection engine must never be able to override default-deny. The
`inspect` chain runs first at priority `-10` with policy `accept` and is the
only chain that contains the NFQUEUE rule. The real `input` chain runs at
priority `0` with policy `drop`. An engine `ACCEPT` verdict means “continue
to the filter chain,” never “allow.” `drop` and `block` rules return
`DROP`.

The queue uses `bypass`. If the engine crashes or is stopped, the kernel
skips inspection and still evaluates `input`. Engine failure fails open only
at the inspection layer, never at the firewall layer.

## Threat model

Ravelin defends against:

- Unsolicited inbound connections to ports that are not explicitly allowed.
- Port scans and opportunistic SSH/Telnet brute force.
- Known-bad source addresses and TTL-bound repeat offenders.
- Simple payload signatures on inspected ports, such as decoy SSH banners or
  HTTP verbs.

Ravelin does not defend against:

- Application exploits or full layer-7 protocol parsing.
- TLS interception or encrypted-payload inspection.
- Volumetric DDoS that saturates the uplink.
- Kernel exploits or local privilege escalation.
- Social engineering and credential theft.

## Language ownership

| Layer | Language | Owns |
|---|---|---|
| NFQUEUE data plane | C | Packet parsing, SID matching, payload and threshold checks, JSONL alerts. |
| Supervisor and control API | Go | Process supervision, runtime reconciliation, watchdog, HTTP API, fsnotify. |
| Policy, rules, correlation, decoy | Python | Schema validation, rule compilation, nftables batches, denylist, honeypot. |

The Go daemon builds with `CGO_ENABLED=0`. The Python control plane uses the
standard library, PyYAML, and the `nft` CLI. It does not require the
`python3-nftables` bindings.

## Install

Fedora:

```sh
sudo scripts/setup-fedora.sh && make all && sudo scripts/install.sh
```

Debian/Ubuntu:

```sh
sudo scripts/setup-debian.sh && make all && sudo scripts/install.sh
```

Arch:

```sh
sudo scripts/setup-arch.sh   && make all && sudo scripts/install.sh
```

Then edit the policy and enable the supervisor:

```sh
sudoedit /etc/ravelin/policy.yaml
sudo systemctl enable --now ravelin
```

`install.sh` installs binaries under `/opt/ravelin/bin`, the Snorpy package
under `/opt/ravelin/python/snorpy`, wrappers under `/opt/ravelin/python`,
server presets under `/opt/ravelin/profiles`, units under `/etc/systemd/system`,
logrotate under `/etc/logrotate.d`, and the example policy at
`/etc/ravelin/policy.yaml` only when it does not already exist (pass
`--profile edge-web|app-node|bastion` for headless
server presets, and `--enable` to enable boot persistence). It does not enable
services unless `--enable` is passed. `uninstall.sh` removes only Ravelin-owned
configuration. Every setup and install script accepts `--dry-run`.

## Quickstart

```sh
sudoedit /etc/ravelin/policy.yaml
sudo systemctl restart ravelin
curl -fsS http://127.0.0.1:9191/health | jq
```

Validate a policy without touching the kernel:

```sh
python3 /opt/ravelin/python/validate.py --policy /etc/ravelin/policy.yaml
```

Preview pending kernel/ruleset changes without modifying the firewall:

```sh
PYTHONPATH=/opt/ravelin/python python3 -m snorpy diff --policy /etc/ravelin/policy.yaml
```

Apply manually:

```sh
sudo python3 /opt/ravelin/python/apply_rules.py \
  --policy /etc/ravelin/policy.yaml \
  --runtime /run/ravelin/runtime.json
```

## Configuration

`/etc/ravelin/policy.yaml` is the single source of truth. The repository copy
is an example with the same schema.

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
  enabled: false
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

rule_files: []
rules: []
watchdog_seconds: 30
```

| Field | Type | Default | Description |
|---|---|---|---|
| `version` | integer | required | `1` is migrated in memory; `2` is current. |
| `default_policy` | string | required | Must be `drop`. |
| `allow.inbound_tcp` | list of ints | `[]` | Accepted TCP destination ports. |
| `allow.inbound_udp` | list of ints | `[]` | Accepted UDP destination ports. |
| `allow.icmp` | bool | `true` | Accept ICMP and ICMPv6. |
| `allow.dhcpv6` | bool | `true` | Accept DHCPv6 client/server ports 546/547. |
| `inline_drop` | list of CIDRs | `[]` | Source addresses dropped before established and allow rules. |
| `engine.enabled` | bool | `false` | Add the NFQUEUE rule to `inspect`. |
| `engine.queue_num` | int | `100` | NFQUEUE number shared with the engine. |
| `engine.queue_bypass` | bool | `true` | Must be `true`; a non-bypass queue can brick connectivity. |
| `engine.max_queue_len` | int | `4096` | Kernel queue length. |
| `honeypot.enabled` | bool | `false` | Start decoy listeners. |
| `honeypot.bind` | string | `0.0.0.0` | Listener address. |
| `honeypot.ports` | list of ints | `[2222]` | Decoy ports. |
| `honeypot.banner` | string | OpenSSH-like | Banner sent on connect. |
| `honeypot.read_timeout_ms` | int | `2000` | Client read window. |
| `honeypot.max_read_bytes` | int | `512` | Maximum captured client bytes. |
| `honeypot.rate_limit_count` | int | `10` | Accepted connections per window. |
| `honeypot.rate_limit_window_seconds` | int | `60` | Rate-limit window. |
| `honeypot.open_firewall` | bool | `true` | Add honeypot ports to the TCP allow set. |
| `autoblock.enabled` | bool | `false` | Run the correlator and apply TTL blocks. |
| `autoblock.ttl_seconds` | int | `3600` | Default block lifetime. |
| `autoblock.max_entries` | int | `10000` | Evict the soonest expiry beyond this. |
| `autoblock.dry_run` | bool | `false` | Log blocks without writing a denylist or applying. |
| `autoblock.allowlist` | list of CIDRs | `[]` | Sources never blocked. |
| `autoblock.sources` | list | `[honeypot, alerts]` | Event sources to consume. |
| `autoblock.block_on_honeypot_tag` | bool | `false` | Block on `honeypot-tag` alerts. |
| `autoblock.min_hits` | int | `1` | Hits within `hit_window_seconds` required before blocking. |
| `autoblock.hit_window_seconds` | int | `60` | Sliding window for `min_hits`. |
| `autoblock.require_established` | bool | `true` | Require established state for TCP honeypot hits and reject unestablished alerts. |
| `autoblock.udp_min_hits` | int | `3` | Hits within `udp_window_seconds` required for stateless UDP alerts. |
| `autoblock.udp_window_seconds` | int | `60` | Sliding window for stateless UDP alerts. |
| `paths` | mapping | `/run/ravelin`, `/var/log/ravelin` | Absolute, distinct runtime and log paths. |
| `rules` | list | `[]` | Structured rules. |
| `rule_files` | list | `[]` | Glob patterns for Snort-style files. |
| `watchdog_seconds` | int | `30` | Watchdog interval; `0` disables it. |

Validation is strict: unknown keys, malformed values, duplicate SIDs, and a
non-`drop` default policy are rejected. A rejected policy never replaces an
existing kernel table. If the table is missing, Snorpy installs a minimal
panic table containing only loopback and established/related accepts, then
returns an error.

### Protocol coverage

`table inet ravelin` uses one pair of input base chains for both address
families.

| Traffic | Rule | Condition |
| --- | --- | --- |
| IPv4 ICMP | accept in `input` | `allow.icmp: true` |
| IPv6 ICMPv6 | accept in `input` | `allow.icmp: true` |
| DHCPv6 (`ip6 nexthdr 17`, UDP 546/547) | accept in `input` | `allow.dhcpv6: true` |
| IPv4 DHCP client (UDP 68) | accept in the panic table only | panic recovery |
| IPv4 UDP 546/547 | no implicit accept | use `inbound_udp` |
| Denylisted sources | drop before established and allow rules | `inline_drop` plus active TTL blocks |

The ICMPv6 accept is intentionally blanket: it covers Neighbor Discovery,
Router Advertisement, MLD, and `ping6`. Disabling `allow.icmp` also disables
IPv6 Neighbor Discovery; that is the documented policy.

## Rules

Rules may be structured in `policy.yaml` or written in constrained
Snort-style files.

Structured:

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
  - sid: 1000002
    action: block
    proto: tcp
    dport: 23
    ttl_seconds: 600
```

Snort-style (`rule_files: ["local.rules"]`):

```text
alert tcp any any -> any 2222 (sid:2000001; rev:1; msg:"SSH banner"; \
  content:"SSH-"; depth:64; \
  threshold:type limit, track by_src, count 20, seconds 60;)
block tcp any any -> any 23 (sid:2000002; ttl:600;)
alert tcp any any -> any 80 (sid:2000003; content:"|47 45 54 20|"; nocase;)
```

Actions:

- `alert` records a JSONL alert and continues.
- `honeypot-tag` records an alert with a tag and continues; the correlator
  can block on it when `block_on_honeypot_tag` is set.
- `drop` and `block` return `DROP`; `block` also carries a TTL hint for the
  correlator.

Supported match fields: `proto`, `src`, `dst`, `sport`, `dport`, `payload`
(`pattern`, `encoding`, `nocase`, `offset`, `depth`), `contents` (list of
content clauses supporting relative `distance` and `within`), optional `pcre`
(when `ravelin-engine` is built with `libpcre2-8`), and `threshold`
(`track`, `count`, `seconds`). Empty `src`, `dst`, `sport`, or `dport` means
`any`. A port may be an integer, a range string such as `"1024:65535"`, or a
list of either. Rule files support `sid`, `rev`, `msg`, multiple `content`
clauses, `nocase`, `offset`, `depth`, `distance`, `within`, `pcre` (when
PCRE2 is enabled), `threshold`, `ttl`, and `tag`; negated options, unknown
options, and `pcre` when PCRE2 is disabled are rejected.

Alerts are JSON lines in `/var/log/ravelin/alerts.jsonl`:

```json
{"ts":"2026-12-12T10:00:00Z","event":"alert","sid":1000001,"rev":1,"action":"alert","msg":"SSH banner on decoy","proto":"tcp","src":"203.0.113.7","dst":"192.0.2.10","sport":51515,"dport":2222,"verdict":"ACCEPT","tag":"ssh-decoy","block":false,"ttl_seconds":3600,"honeypot_tag":"ssh-decoy"}
```

## Auto-block and correlation

When `autoblock.enabled` is true, the supervisor runs the correlator. It
tails the honeypot and alert logs, takes `src_ip`/`src` from connect and
blocking alert events, and maintains a versioned TTL denylist in
`/run/ravelin/denylist.json`. The next apply drops those sources before
established and allow rules, so an active block also cuts existing flows.

Properties:

- Loopback, RFC1918, link-local, and IPv6 ULA sources are never blocked.
- `autoblock.allowlist` adds CIDRs that are never blocked.
- Repeated hits refresh the expiry and do not duplicate the `block` event.
- `max_entries` evicts the soonest expiry.
- Every block expires; there are no permanent entries.
- The denylist is reloaded at correlator start, so blocks survive a restart.
- The correlator triggers applies in-process under the shared apply lock.

Enable it only after deciding that active defense matches your threat model:

```yaml
autoblock:
  enabled: true
  ttl_seconds: 3600
  max_entries: 10000
  dry_run: false
  allowlist: [198.51.100.0/24]
  sources: [honeypot, alerts]
  block_on_honeypot_tag: false
```

Use `dry_run: true` first. Block and unblock events go to
`/var/log/ravelin/blocks.jsonl`.

## Honeypot

> The honeypot must run on an isolated host or VLAN with default-deny
> egress. Never expose it on a host with production data without network
> isolation.

`python/honeypot.py` is a standard-library asyncio decoy. It binds one server
per configured port, sends the configured banner, captures up to
`max_read_bytes` within `read_timeout_ms`, and appends one JSON line per
connection to `/var/log/ravelin/honeypot.jsonl`. Each source IP is limited to
`rate_limit_count` accepted connections per `rate_limit_window_seconds`;
excess connections are logged as `rate_limited`.

```json
{"ts":"2026-12-12T10:00:00Z","event":"connect","src_ip":"203.0.113.7","src_port":51515,"dst_port":2222,"banner_sent":true,"client_len":23,"client_bytes_b64":"U1NILTItMC1vcGVuc3NoXzkuMw0K"}
{"ts":"2026-12-12T10:00:01Z","event":"rate_limited","src_ip":"203.0.113.7"}
```

Run it manually:

```sh
sudo python3 /opt/ravelin/python/honeypot.py \
  --bind 0.0.0.0 --ports 2222 --log /var/log/ravelin/honeypot.jsonl
```

The listener never initiates outbound connections. Network isolation keeps a
probing or compromised client from using the decoy as a pivot.

## HTTP API

The default listen address is `127.0.0.1:9191`; pass `--listen` to change it
(or `--listen none` when using `--unix-socket` alone). Pass `--unix-socket`
to also listen on a `0600` Unix domain socket (for example
`/run/ravelin/control.sock`), and optionally `--auth-token`,
`--auth-token-file`, or `RAVELIN_API_TOKEN` to require `Authorization: Bearer`
on mutating endpoints. Requests over TCP whose `Host` header does not match
the configured address or a loopback alias are rejected with HTTP 400.

`GET /health`:

```json
{
  "ok": true,
  "profile": "edge-web",
  "fingerprint": "...",
  "kernel_table": "present",
  "default_deny": true,
  "engine_enabled": true,
  "engine":    {"running": true,  "pid": 1234, "restarts": 0, "last_exit": null},
  "honeypot_enabled": true,
  "honeypot":  {"running": true,  "pid": 1235, "restarts": 0, "last_exit": null},
  "autoblock_enabled": false,
  "autoblock": {"running": false, "pid": 0,    "restarts": 0, "last_exit": null},
  "denylist": {"active_entries": 0, "max_entries": 10000},
  "counters": {"packets_inspected": 0, "alerts_emitted": 0, "drops": 0, "queue_overruns": 0},
  "reload_status": {"last_status": "idle", "pending_confirmation": false, "reload_count": 0, "reload_errors": 0, "rollback_count": 0, "engine_reload_count": 0, "engine_reload_errors": 0, "engine_last_reload_ok": true},
  "forwarding": {"enabled": false, "forwarded": 0, "dropped": 0, "errors": 0}
}
```

`ok` is true only when the table exists, both `input` and `forward` report
`drop`, and every enabled child is running. Disabled children do not fail
health.

Endpoints:

- `GET /metrics` returns structured JSON counters (`packets_inspected`,
  `alerts_emitted`, `drops`, `queue_overruns`, `active_denylist_count`,
  `denylist_max_entries`, `kernel_table_present`, `default_deny`,
  `child_restarts`, `reload`, `forwarding`) or Prometheus text format with
  `?format=prometheus`.
- `POST /policy/validate` compiles and validates, without applying.
- `POST /policy/reload` validates, applies, and reconciles children (supports
  `?revert_after=60` or `?safe=true&confirm_timeout=60`, or `reload.safe_apply: true`).
- `POST /policy/confirm` confirms a pending safe-apply reload.
- `POST /policy/rollback` immediately restores the pre-reload ruleset.
- `POST /rules/reload` is a compatibility alias.
- `POST /honeypot/restart` restarts the supervised honeypot.

## Server variant safety

For headless 24/7 servers (`profiles/edge-web.yaml`, `profiles/app-node.yaml`,
`profiles/bastion.yaml`):

- Role profiles:
  - `edge-web`: public web/proxy servers (`allow.inbound_tcp: [22, 80, 443]`, decoys `[2222, 8080]` with `http` banner).
  - `app-node`: internal upstream workers (`allow.inbound_tcp: [22, 8080]`, RFC1918 `admin_allow_cidrs`, decoys `[2222, 6379]` with `redis` banner).
  - `bastion`: SSH jump hosts (`allow.inbound_tcp: [22]`, aggressive `min_hits: 1`, decoy `[2222]` with `openssh` banner).
- `admin_allow_cidrs` and `protected_ports` prevent `inline_drop`, `autoblock`,
  honeypots, and `drop`/`block` rules from locking out SSH (port `22` or a
  custom SSH port) or management paths, including IPv4-mapped IPv6 and
  link-local SSH peers.
- `snorpy preflight` / `apply_rules.py --preflight` separates hard blockers
  (active `firewalld`/`ufw`, `collision_policy: fail` socket conflicts) from
  informational warnings (`collision_policy: skip`, Docker NAT notice).
- `reload.safe_apply` and `apply_rules.py --revert-after 60` (with `--wait` or
  detached timer) snapshot the previous ruleset to `/run/ravelin/rollback.json`
  and auto-revert if unconfirmed, even across `ravelin-daemon` restarts.
- **Lockout recovery:** run `POST /policy/rollback` (or
  `apply_rules.py --policy /etc/ravelin/policy.yaml --rollback`) to revert a
  staged reload immediately; from an out-of-band console, fix
  `/etc/ravelin/policy.yaml` and restart `ravelin`, or run
  `nft delete table inet ravelin` after stopping `ravelin` if immediate emergency
  clearance is required.
- `honeypot.collision_policy: skip` checks active `/proc/net/tcp{,6}` listeners
  and `EADDRINUSE` so decoy listeners never collide with real server services,
  with bounded read-only `banner_profile` decoys (`openssh`, `http`, `redis`,
  `telnet`, `smtp`).
- Per-subnet (`/24`/`/64`) dampening and repeat-offender cooldowns bound
  correlator/apply churn; log files (`alerts.jsonl`, `honeypot.jsonl`,
  `blocks.jsonl`) and in-memory maps stay bounded under sustained scan traffic.
- Optional non-blocking `forwarding` ships alerts, blocks, and audit events to
  `journald`, `syslog`, or an HTTP `webhook` via a bounded queue without ever
  blocking packet inspection or nftables enforcement.

## Fail-safe behavior

- The `inspect` queue uses `bypass`; engine death cannot block traffic.
- `input` and `forward` are always `drop`.
- Invalid policy never replaces a live table.
- A missing table during runtime is restored by the watchdog.
- A table that is not default-deny is restored by the watchdog.
- Snorpy refuses to emit a non-bypass queue.
- Panic recovery installs loopback and established/related only.

### Idempotent applies and incremental set sync

`apply_rules.py` acquires `/run/ravelin/apply.lock`, builds the target,
compares the canonical kernel state (ignoring handles, counters, and packet
counts) and the fingerprint, and skips the kernel entirely when both match.
When `table inet ravelin` already matches policy, rules, and chain/set
structure and only `denylist.json` entries changed, Snorpy syncs the named
sets `denylist_v4` and `denylist_v6` incrementally with `add element` /
`delete element` batches. Any policy, rule, or structural drift triggers a
full atomic `nft` table replacement, leaving no unfirewalled gap.

The fingerprint lives at `/run/ravelin/.last-applied-fingerprint`. The
directory is tmpfs, so the first boot always applies. A failed apply never
updates the fingerprint.

## Testing

End-to-end smoke test, root-only, on a disposable VM or container:

```sh
sudo scripts/smoke_test.sh
```

It verifies the two-chain layout, default-deny, rejection of an invalid
policy without kernel changes, idempotency, the API (including `/metrics`),
the honeypot, watchdog restoration after deletion, engine restart, and
Host-header rejection. It tracks explicit process groups and PIDs and does
not use `pkill -f`.

Regression tests need no root privileges:

```sh
python3 -m unittest discover -s tests -v
```

They cover schema validation and migration, structured and Snort-style rule
parsing (including property/fuzz tests), ruleset shape, panic rules, state
canonicalization, idempotent apply and incremental set sync, `diff` previews,
kernel-drift detection, denylist capping/migration, anti-spoofing correlation,
honeypot rate limits, and log rotation. Also run:

```sh
make all
make -C c-engine test
make -C c-engine fuzz-smoke   # requires clang with libFuzzer
go test -count=1 ./...
go vet ./...
bash -n scripts/*.sh
```

## Operational notes

- `systemd/ravelin.logrotate` rotates `honeypot.jsonl`, `alerts.jsonl`, and
  `blocks.jsonl` daily with 14 compressed backups.
- `/run/ravelin` is cleared on reboot; policy is re-applied on boot.
- Use `dry_run` and `inline_drop` before enabling automatic blocking.
- Audit `/var/log/ravelin/blocks.jsonl`; active defense can catch shared NAT
  addresses and monitoring probes.

## Roadmap

- Richer Snort option coverage (`flow`, `byte_test`).
- eBPF backend as an alternative to NFQUEUE.
- TOML configuration alongside YAML.
- IPv6 honeypot listeners.

## License

MIT. See [LICENSE](LICENSE). Copyright (c) Ravelin contributors.
