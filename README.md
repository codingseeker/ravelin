# Ravelin — decoy out front, deny by default behind.

Ravelin is a small, auditable opsec stack for a single Linux host: a
default-deny nftables wall, a C NFQUEUE inspection engine, a Go supervisor
with a loopback-only HTTP API, and an isolated Python honeypot. The honeypot
is the decoy out front; the firewall is the wall behind it. Every component
runs under systemd, makes no cloud calls, emits no telemetry, and leaves the
nftables policy in force if the inspection engine dies.

## Architecture

```text
inbound packets
      |
      v
kernel
      |
      v
nftables: table inet ravelin (default-deny)
      |
      +--> NFQUEUE 100 --> ravelin-engine (C)
                                ^
                                | SIGHUP on rules.json change
                                |
ravelin-daemon (Go) ------------+
HTTP 127.0.0.1:9191
      |
      +--> /health, /rules/reload
      |
      +--> spawns/monitors --> apply_rules.py (Python) --> nft
      |
      +--> spawns/monitors --> honeypot.py (Python)
                                     |
                                     +--> /var/log/ravelin/honeypot.jsonl
```

## Threat model

Ravelin defends against:

- Unsolicited inbound connections to ports that are not explicitly allowed.
- Basic port scans that probe closed or filtered ports.
- Opportunistic SSH and Telnet brute force, which the honeypot records as a
  signal without exposing a real service.

Ravelin does not defend against:

- Layer 7 attacks such as HTTP request smuggling or application exploits (v1
  inspects packets, not application payloads).
- TLS interception or attacks that depend on breaking transport encryption.
- Volumetric DDoS that saturates the uplink before packets reach the host.
- Kernel exploits or privilege escalation on the host itself.
- Social engineering and credential theft outside the network path.

Fail-open on engine death is explicit: the queue rule uses `bypass`, so if
`ravelin-engine` exits, packets skip the queue step and continue through
nftables. The `table inet ravelin` default-deny policy is the safety net and
remains in effect; the engine is never the only enforcement point.

## Language ownership

| Layer | Language | Why |
|---|---|---|
| NFQUEUE data plane | C | Packet inspection needs predictable latency, direct libnetfilter_queue access, and no runtime. |
| Supervisor, HTTP API, process management | Go | Static binaries, straightforward concurrency, and a small loopback-only control surface. |
| Policy application, nftables, honeypot | Python | The distro nftables bindings and standard-library asyncio keep rule logic and the decoy easy to audit. |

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

`install.sh` installs binaries under `/opt/ravelin/`, Python modules under
`/opt/ravelin/python/`, units under `/etc/systemd/system/`, the logrotate
configuration at `/etc/logrotate.d/ravelin`, and the example policy at
`/etc/ravelin/policy.yaml` only when that file does not already exist. It does
not enable services. `uninstall.sh` removes the Ravelin logrotate
configuration and leaves unrelated files in `/etc/logrotate.d/` untouched.
Every setup and install script accepts `--dry-run`.

## Quickstart

```sh
sudoedit /etc/ravelin/policy.yaml
sudo systemctl restart ravelin
curl -fsS http://127.0.0.1:9191/health | jq
```

## HTTP API

The supervisor listens on `127.0.0.1:9191` only. Requests whose `Host`
header is not `127.0.0.1:9191` or `localhost:9191` are rejected with HTTP
400.

`GET /health` reports the supervised children and the kernel firewall
table:

```json
{
  "ok": true,
  "kernel_table": "present",
  "engine":    {"running": true,  "pid": 1234, "restarts": 0, "last_exit": null},
  "honeypot":  {"running": true,  "pid": 1235, "restarts": 0, "last_exit": null},
  "autoblock": {"running": false, "pid": 0,    "restarts": 0, "last_exit": null}
}
```

`kernel_table` is `present` when `nft list table inet ravelin` exits 0
within a three-second timeout, and `missing` otherwise, including timeouts
and permission errors. `ok` is `true` only when `kernel_table` is `present`
and both the engine and the honeypot report running.

## Configuration

The single source of truth for allow-rules is `/etc/ravelin/policy.yaml`.
The repository copy is an example with the same schema.

```yaml
version: 1
default_policy: drop
allow_inbound_tcp: [22, 80, 443]
allow_inbound_udp: []
allow_icmp: true
inline_drop: []
nfqueue:
  enabled: false
  queue_num: 100
honeypot:
  enabled: true
  ports: [2222]
  log_path: /var/log/ravelin/honeypot.jsonl
autoblock:
  enabled: false
  ttl_seconds: 3600
  max_entries: 10000
  dry_run: false
```

| Field | Type | Default | Description |
|---|---|---|---|
| `version` | integer | required, must be `1` | Policy schema version. |
| `default_policy` | string | required, `drop` or `accept` | Policy for the `input` chain. Use `drop`. |
| `allow_inbound_tcp` | list of integers | required, `[]` in the example | TCP destination ports accepted before the queue step. |
| `allow_inbound_udp` | list of integers | required, `[]` in the example | UDP destination ports accepted before the queue step. |
| `allow_icmp` | boolean | required, `true` in the example | Accept ICMP and ICMPv6. |
| `inline_drop` | list of IP strings | optional, `[]` in the example | Source addresses dropped before the port allow-rules. Also satisfies the NFQUEUE denylist guard. |
| `nfqueue` | mapping | required | Container for NFQUEUE settings. |
| `nfqueue.enabled` | boolean | required, `false` in the example | Add `queue num <queue_num> bypass` to the input chain. |
| `nfqueue.queue_num` | integer | required, `100` in the example | NFQUEUE number; must match the engine. |
| `honeypot` | mapping | required | Container for honeypot settings. |
| `honeypot.enabled` | boolean | required, `true` in the example | Start the decoy listener. |
| `honeypot.ports` | list of integers | required, `[2222]` in the example | Ports the honeypot listens on. |
| `honeypot.log_path` | string | `/var/log/ravelin/honeypot.jsonl` | JSONL destination used by the supervisor when it launches the honeypot. |
| `autoblock` | mapping | optional | Container for honeypot auto-block settings. |
| `autoblock.enabled` | boolean | `false` | Spawn `autoblock.py` and add its entries to the input chain. |
| `autoblock.ttl_seconds` | integer | `3600` | Seconds before a blocked source is released. |
| `autoblock.max_entries` | integer | `10000` | Maximum tracked sources; the oldest expiry is evicted first. |
| `autoblock.dry_run` | boolean | `false` | Log auto-block events without writing `denylist.json` or changing nftables. |

`apply_rules.py` validates every key except `honeypot.log_path` and rejects a
missing or malformed value instead of applying an implicit default. The
generated ruleset accepts established and related connections, accepts
loopback, applies the configured ICMP and port allow-rules, optionally queues
to NFQUEUE, and then falls through to `default_policy`. The `forward` chain is
always dropped and the `output` chain is accepted.

### Protocol coverage

`table inet ravelin` uses one input chain for both address families. The
established/related and loopback accepts, the `inline_drop` and autoblock
source drops, and the `allow_inbound_tcp` / `allow_inbound_udp` port accepts
therefore apply to IPv4 and IPv6 alike.

| Traffic | Rule | Condition |
| --- | --- | --- |
| IPv4 ICMP (`ip protocol 1`) | accept | `allow_icmp: true` |
| IPv6 ICMPv6 (`ip6 nexthdr 58`) | accept | `allow_icmp: true` |
| IPv6 Neighbor Discovery / Router Advertisement | covered by the ICMPv6 accept | `allow_icmp: true` |
| DHCPv6 client/server (`ip6 nexthdr 17`, UDP ports 546 and 547) | accept | always |
| IPv4 UDP on ports 546 or 547 | no implicit accept | only via `allow_inbound_udp` |

The ICMPv6 accept is deliberately blanket rather than a second, narrower
Neighbor Discovery rule: `ip6 nexthdr 58 accept` already covers NDP, RA, MLD,
and `ping6`, so a separate ND rule was redundant and could not change the
verdict. Disabling `allow_icmp` drops all ICMP and ICMPv6, which also disables
IPv6 Neighbor Discovery; that is the documented policy, not a hidden fallback.
DHCPv6 is accepted independently of `allow_icmp` and `allow_inbound_udp`
because it is required control traffic for IPv6 address assignment.

The source-drop rules are emitted after the control-traffic accepts and before
the configured port accepts. A denylisted source can therefore still send
ICMP, ICMPv6, or DHCPv6; those protocols follow the policy above.

### Auto-block on honeypot hits

When `autoblock.enabled` is true, the supervisor runs `python/autoblock.py` as a
third supervised child. It tails `honeypot.jsonl`, takes the `src_ip` from each
`connect` event, and maintains a TTL-bound block list in
`/run/ravelin/denylist.json`. `apply_rules.py` reads that file and emits
`ip saddr { ... } drop` and `ip6 saddr { ... } drop` rules ahead of the port
allow-rules. A change to the file triggers a re-apply within ten seconds.

`scripts/install.sh` copies `python/autoblock.py` to `/opt/ravelin/python`.
If autoblock is enabled but that file is missing, the daemon exits at startup
with an error naming the path rather than running without the worker. Invalid
`src_ip` values are ignored; repeated hits from an already blocked source only
refresh its expiry and produce one `block` event. Block and unblock events go
to `/var/log/ravelin/autoblock.jsonl`. The canonical denylist is written
atomically: a failed write is reported to the daemon journal and the event log,
the previous denylist file is left unchanged, and the worker retries once per
second while the entry is pending. If the worker is terminated before a
successful write, the event log retains the block event but the in-memory
entry is not replayed after restart; this is the remaining delivery
limitation.

This feature is off by default. Enable it only after deciding that automatic
blocking matches your threat model:

```yaml
autoblock:
  enabled: true
  ttl_seconds: 3600
  max_entries: 10000
  dry_run: false
```

Then restart the supervisor:

```sh
sudo systemctl restart ravelin
```

Warnings:

- This is active defense. Audit `/var/log/ravelin/autoblock.jsonl` and expect
  false positives from scanners, shared NAT addresses, and monitoring probes.
- Loopback, RFC1918, link-local, and IPv6 unique-local sources are never
  blocked. Those networks are skipped by design.
- TTL is enforced. Every block expires after `ttl_seconds`; there are no
  permanent blocks and `max_entries` evicts the oldest expiry first.
- Use `dry_run: true` first. Events still reach `autoblock.jsonl`, but
  `denylist.json` and nftables stay unchanged.
- A change to `denylist.json` triggers a re-apply at most once every ten
  seconds. If you manage the file yourself, you can instead run
  `apply_rules.py` from a systemd timer; the supervisor's re-apply is the
  default.
- `systemd/ravelin.logrotate` rotates both `honeypot.jsonl` and
  `autoblock.jsonl` daily with 14 compressed backups. Repeated installs keep
  this configuration current; uninstall removes only
  `/etc/logrotate.d/ravelin`.

## Honeypot

> Honeypot MUST run on an isolated host/VLAN with default-deny egress.
> Never expose it on a host with production data without network isolation.

`python/honeypot.py` is a standard-library-only decoy SSH listener. It binds
one asyncio server per configured port, sends an SSH banner, captures up to
512 bytes of client input within a two-second window, and appends one JSON
line per connection to `/var/log/ravelin/honeypot.jsonl`. Each source IP is
limited to 10 accepted connections per 60 seconds; excess connections are
closed without a banner and logged as `rate_limited`. The listener binds
`0.0.0.0` (IPv4) only; it does not accept IPv6 connections or report IPv6
source addresses.

```json
{"ts":"2026-11-28T21:40:00Z","event":"connect","src_ip":"203.0.113.7","src_port":51515,"dst_port":2222,"banner_sent":true,"client_len":23,"client_bytes_b64":"U1NILTItMC1vcGVuc3NoXzkuMw0K"}
{"ts":"2026-11-28T21:40:01Z","event":"rate_limited","src_ip":"203.0.113.7"}
```

Run it manually with:

```sh
sudo python3 /opt/ravelin/python/honeypot.py --ports 2222 --log /var/log/ravelin/honeypot.jsonl
```

The listener never initiates outbound connections. Network isolation keeps a
probing or compromised client from using the decoy as a pivot, and the log
should be shipped out of band from the isolated host.

## Testing

Run the end-to-end smoke test as root on a disposable VM or container:

```sh
sudo scripts/smoke_test.sh
```

The test applies `policy.yaml`, starts the installed daemon, checks `/health`,
honeypot logging, engine restart after `SIGKILL`, `POST /rules/reload`,
nftables isolation outside `table inet ravelin`, and rejection of a
non-loopback `Host` header. It then deletes `table inet ravelin` and removes
the test log. CI treats `python3 -c "import nftables"` as advisory because
some runners do not provide the distro bindings even when the rest of the
build works.

Regression tests need no root privileges and use only the standard library:

```sh
python3 -m unittest discover -s tests -v
```

They cover the generated IPv4/IPv6 ruleset, autoblock behavior, forced log
rotation, and isolated install/uninstall behavior in temporary directories.
`systemd-analyze verify systemd/ravelin.service` checks the unit independently
of a running systemd.

## Fail-safe behavior

When `nfqueue.enabled` is true, `apply_rules.py` emits
`queue num <queue_num> bypass` in the `table inet ravelin` input chain.
`bypass` is the fail-safe: if no process is bound to queue 100 because
`ravelin-engine` crashed, is restarting, or was killed, the kernel skips the
queue step and continues normal nftables evaluation instead of dropping
packets for lack of a listener. The base default-deny policy and the allow
rules therefore remain the enforcement point at all times. Engine death
fails open at the inspection layer, not at the firewall layer, and the
supervisor's restart loop is a recovery mechanism rather than a security
boundary.

`apply_rules.py` refuses to emit the queue rule when `nfqueue.enabled` is true
but the denylist (`inline_drop` plus any active autoblock entries) is empty. It
exits non-zero without touching the kernel, because a queue with no denylist
would regress the intended default-deny behavior to default-allow.

`GET /health` reflects the kernel table, not just child process state. If
`table inet ravelin` is deleted out-of-band or was never applied, `ok` is
false and `kernel_table` is `missing` even while both supervised children
are running.

### Idempotent applies

`apply_rules.py` diffs the target derived from `policy.yaml` against the
kernel and the cached fingerprint. When the table exists and the fingerprint
matches, the script skips flush and apply entirely, logs a `skipped` event,
and does not modify the kernel or write any files. A policy change, a missing
table, or a missing or stale cache forces a real apply. The fingerprint covers
the validated policy and the canonical ruleset dict, so a policy edit
invalidates the cache even when the rendered nft text is unchanged.

The cache lives in `/run/ravelin/` as `.last-applied-fingerprint`. That
directory is tmpfs and is cleared on reboot, so the first boot after
power-on always applies. A failed apply never updates the cache, which
forces the next run to apply again instead of trusting stale state.

## Roadmap

- L7 inspection for HTTP and TLS metadata.
- eBPF backend as an alternative to NFQUEUE.
- TOML configuration alongside the YAML policy.
- IPv6 honeypot listener and IPv6 source reporting.
- Prometheus metrics for verdicts, restarts, and honeypot hits.

## License

MIT. See [LICENSE](LICENSE). Copyright (c) Ravelin contributors.
