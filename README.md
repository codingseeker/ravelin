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
`/opt/ravelin/python/`, units under `/etc/systemd/system/`, and the example
policy at `/etc/ravelin/policy.yaml` only when that file does not already
exist. It does not enable services. Every setup and install script accepts
`--dry-run`.

## Quickstart

```sh
sudoedit /etc/ravelin/policy.yaml
sudo systemctl restart ravelin
curl -fsS http://127.0.0.1:9191/health | jq
```

## Configuration

The single source of truth for allow-rules is `/etc/ravelin/policy.yaml`.
The repository copy is an example with the same schema.

```yaml
version: 1
default_policy: drop
allow_inbound_tcp: [22, 80, 443]
allow_inbound_udp: []
allow_icmp: true
nfqueue:
  enabled: false
  queue_num: 100
honeypot:
  enabled: true
  ports: [2222]
  log_path: /var/log/ravelin/honeypot.jsonl
```

| Field | Type | Default | Description |
|---|---|---|---|
| `version` | integer | required, must be `1` | Policy schema version. |
| `default_policy` | string | required, `drop` or `accept` | Policy for the `input` chain. Use `drop`. |
| `allow_inbound_tcp` | list of integers | required, `[]` in the example | TCP destination ports accepted before the queue step. |
| `allow_inbound_udp` | list of integers | required, `[]` in the example | UDP destination ports accepted before the queue step. |
| `allow_icmp` | boolean | required, `true` in the example | Accept ICMP and ICMPv6. |
| `nfqueue` | mapping | required | Container for NFQUEUE settings. |
| `nfqueue.enabled` | boolean | required, `false` in the example | Add `queue num <queue_num> bypass` to the input chain. |
| `nfqueue.queue_num` | integer | required, `100` in the example | NFQUEUE number; must match the engine. |
| `honeypot` | mapping | required | Container for honeypot settings. |
| `honeypot.enabled` | boolean | required, `true` in the example | Start the decoy listener. |
| `honeypot.ports` | list of integers | required, `[2222]` in the example | Ports the honeypot listens on. |
| `honeypot.log_path` | string | `/var/log/ravelin/honeypot.jsonl` | JSONL destination used by the supervisor when it launches the honeypot. |

`apply_rules.py` validates every key except `honeypot.log_path` and rejects a
missing or malformed value instead of applying an implicit default. The
generated ruleset accepts established and related connections, accepts
loopback, applies the configured ICMP and port allow-rules, optionally queues
to NFQUEUE, and then falls through to `default_policy`. The `forward` chain is
always dropped and the `output` chain is accepted.

## Honeypot

> Honeypot MUST run on an isolated host/VLAN with default-deny egress.
> Never expose it on a host with production data without network isolation.

`python/honeypot.py` is a standard-library-only decoy SSH listener. It binds
one asyncio server per configured port, sends an SSH banner, captures up to
512 bytes of client input within a two-second window, and appends one JSON
line per connection to `/var/log/ravelin/honeypot.jsonl`. Each source IP is
limited to 10 accepted connections per 60 seconds; excess connections are
closed without a banner and logged as `rate_limited`.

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

## Roadmap

- L7 inspection for HTTP and TLS metadata.
- eBPF backend as an alternative to NFQUEUE.
- TOML configuration alongside the YAML policy.
- Full IPv6 parity for allow-rules and honeypot reporting.
- Prometheus metrics for verdicts, restarts, and honeypot hits.
- Optional fail2ban-style automatic blocking on honeypot hits.

## License

MIT. See [LICENSE](LICENSE). Copyright (c) Ravelin contributors.
