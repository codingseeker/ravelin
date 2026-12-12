# systemd units

Two units are provided:

| Unit | Role |
|---|---|
| `ravelin.service` | Validates and applies policy, then runs the Go supervisor, which starts the C engine and, when enabled, the honeypot and correlator. |
| `ravelin-honeypot.service` | Runs a standalone honeypot outside the Go supervisor. |

Run the honeypot under one unit only.

## Install locations

Fedora:

- Vendor units: `/usr/lib/systemd/system/`
- Local/admin overrides: `/etc/systemd/system/`

Debian/Ubuntu and Arch:

- `/etc/systemd/system/`

Copy the unit files into the appropriate directory, then reload and enable:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now ravelin
```

Check the service and follow its journal:

```sh
systemctl status ravelin
journalctl -u ravelin -f
```

For the standalone honeypot instead:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now ravelin-honeypot
systemctl status ravelin-honeypot
journalctl -u ravelin-honeypot -f
```

## Supervisor-managed stack

`ravelin.service` performs these steps in order:

1. `RuntimeDirectory=ravelin` creates `/run/ravelin`.
2. `ExecStartPre` runs `apply_rules.py`, which validates the policy before
   touching the kernel, acquires the apply lock, and writes the two-chain
   default-deny ruleset, `rules.json`, `runtime.json`, and the fingerprint.
3. `ravelin-daemon` reads `/run/ravelin/runtime.json` and starts the engine,
   and the honeypot and correlator when enabled.
4. The daemon reports child state and default-deny status through
   `GET http://127.0.0.1:9191/health`.

The daemon:

- restarts children with exponential backoff;
- sends `SIGHUP` to the engine when `rules.json` changes;
- restarts only the components whose `runtime.json` section changed;
- re-applies policy if the kernel table is missing or no longer default-deny.

An invalid policy fails the unit start and leaves an existing kernel table
untouched. If the table is missing, Snorpy installs a minimal panic table
(loopback and established/related only) before returning the error. This is
deliberate fail-safe behavior; fix the policy before restarting on a remote
host.

## Standalone honeypot

`ravelin-honeypot.service` starts
`/opt/ravelin/bin/ravelin-honeypot --bind 0.0.0.0 --ports 2222 --log /var/log/ravelin/honeypot.jsonl`.
`ravelin-honeypot` is a thin wrapper under `/opt/ravelin/bin/`; `install.sh`
creates it. The wrapper execs
`python3 /opt/ravelin/python/honeypot.py "$@"`.

The standalone unit uses `DynamicUser=yes`, so systemd allocates a transient
UID and runs the honeypot without a permanent system account. It is intended
for unprivileged ports only (>= 1024); the default `2222` is unprivileged.
Do not use this unit for ports 22, 80, 443, or any other port below 1024.

If you use the standalone unit, disable the supervisor-managed honeypot so
both do not bind the same port:

```yaml
honeypot:
  enabled: false
  ports: [2222]
```

The trade-off:

- Supervisor-managed: integrated restart/backoff, one unit, `/health`
  visibility, and correlation, but the honeypot is a child of the root
  daemon.
- Standalone: separate cgroup, transient unprivileged user, independent
  restart policy, but no health integration or correlation and a second unit
  to operate.

## Directories and permissions

`ravelin.service` sets:

```ini
RuntimeDirectory=ravelin
LogsDirectory=ravelin
ReadWritePaths=/run/ravelin /var/log/ravelin
```

`ravelin-honeypot.service` sets:

```ini
LogsDirectory=ravelin
ReadWritePaths=/var/log/ravelin
```

`RuntimeDirectory=` creates `/run/ravelin` (0755) for the rules, runtime
document, denylist, fingerprint, and lock, and removes it when the unit stops.
`LogsDirectory=` creates `/var/log/ravelin` (0755) for `honeypot.jsonl`,
`alerts.jsonl`, and `blocks.jsonl` and keeps it across restarts. Both
directives exclude their paths from `ProtectSystem=strict`.

The standalone honeypot does not manage `/run/ravelin`. It never reads the
compiled rules, and a second `RuntimeDirectory=ravelin` would delete the
supervisor's runtime files when the honeypot stops.

If you remove those directives, create the directories yourself and make sure
the service user can write them. `ReadWritePaths=` only grants access inside
the sandbox; it does not create missing paths.

## Hardening

Both units use:

- `StartLimitIntervalSec=60`, `StartLimitBurst=5`
- `NoNewPrivileges=yes`
- `ProtectSystem=strict`
- `ProtectHome=yes`
- `PrivateTmp=yes`, `PrivateDevices=yes`, `RestrictNamespaces=yes`
- `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectKernelLogs=yes`
- `ProtectControlGroups=yes`, `ProtectHostname=yes`, `ProtectClock=yes`
- `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`
- `SystemCallArchitectures=native`, `SystemCallFilter=@system-service`
- `MemoryAccounting=yes`, `MemoryMax=`, `TasksMax=`, `LimitNOFILE=`, `UMask=0027`
- `ReadWritePaths` limited to the runtime and/or log directories

`ravelin.service` sets `Restart=always` and `WatchdogSec=60` (paired with
`sd_notify` `READY=1`/`WATCHDOG=1` in `ravelin-daemon`). It runs as `User=root`
because it supervises the C engine and the nftables workflow.
`CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW` and
`AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW` restrict capabilities to what
`nft` and `libnetfilter_queue` require, and `RestrictAddressFamilies` allows
only `AF_INET`, `AF_INET6`, `AF_UNIX`, and `AF_NETLINK`. It also opens
`/run/ravelin/control.sock` (`0600`) alongside `127.0.0.1:9191`.

The standalone honeypot uses `DynamicUser=yes` and binds only unprivileged
ports, so it needs no capabilities. It sets `CapabilityBoundingSet=` to the
empty set, does not set `AmbientCapabilities=`, sets `--collision-policy skip`,
and restricts address families to `AF_INET`, `AF_INET6`, and `AF_UNIX`.

## Verify

```sh
systemd-analyze verify systemd/ravelin.service
systemd-analyze verify systemd/ravelin-honeypot.service
```

On a host where `/opt/ravelin/bin/ravelin-daemon`,
`/opt/ravelin/bin/ravelin-engine`, and `/opt/ravelin/bin/ravelin-honeypot`
are installed, both commands exit 0 with no output.

## nftables

`ravelin.service` is ordered after `nftables.service` and runs `apply_rules.py`
in `ExecStartPre` so `table inet ravelin` is enforced on every boot. Install
`nftables` and `logrotate` and enable boot persistence across `dnf` (Fedora/RHEL)
or `apt` (Debian/Ubuntu):

```sh
sudo dnf install nftables logrotate   # Fedora / RHEL
sudo apt install nftables logrotate   # Debian / Ubuntu
sudo pacman -S nftables logrotate     # Arch
sudo systemctl enable --now nftables ravelin
```

The `inspect` input chain at priority `-10` carries the bypass queue. The
`input` input chain at priority `0` carries the default-deny policy and all
allow rules. Engine death therefore fails open only at inspection.

## Server role profiles

Three starter profiles ship under `/opt/ravelin/profiles/` (pass
`--profile <name>` to `scripts/install.sh`):

| Profile | Typical Role | Open `inbound_tcp` | Decoy Ports (`collision_policy: skip`) |
|---|---|---|---|
| `edge-web` | Public TLS/reverse-proxy edge | `22`, `80`, `443` | `2222` (`openssh`/http alt), `8080` (`http`) |
| `app-node` | Internal API/app worker (`10/8`, `172.16/12`, `192.168/16` admin-allowed) | `22`, `8080` | `2222`, `6379` (`redis`) |
| `bastion` | Dedicated SSH jump host (`min_hits: 1`) | `22` | `2222` (`openssh`) |

Always populate `admin_allow_cidrs` (for `edge-web` and `bastion`) and keep SSH
(default `22`, or your custom `sshd` port) in both `protected_ports.tcp` and
`allow.inbound_tcp`.

## Server lockout recovery

- **Staged reloads (`--revert-after` / `safe_apply`):** Prefer
  `curl -X POST 'http://127.0.0.1:9191/policy/reload?safe=true&confirm_timeout=60'`
  or `sudo python3 /opt/ravelin/python/apply_rules.py --policy /etc/ravelin/policy.yaml --revert-after 60`.
  If connectivity stays healthy, run `POST /policy/confirm` or
  `apply_rules.py --confirm`; otherwise Ravelin automatically restores the
  pre-reload ruleset from `/run/ravelin/rollback.json` when the timer expires
  (including across `ravelin.service` restarts).
- **Manual rollback via API or CLI (from an existing session or OOB console):**
  `curl -X POST http://127.0.0.1:9191/policy/rollback` or
  `sudo python3 /opt/ravelin/python/apply_rules.py --policy /etc/ravelin/policy.yaml --rollback`.
- **Emergency host console / IPMI / serial recovery:**
  1. Fix `/etc/ravelin/policy.yaml` (verify with `python3 /opt/ravelin/python/validate.py --policy /etc/ravelin/policy.yaml`) and run `sudo systemctl restart ravelin`.
  2. If locked out with no valid backup policy yet, clear Ravelin's table temporarily (`sudo nft delete table inet ravelin && sudo systemctl stop ravelin`), restore SSH/admin rules, then restart `ravelin`.
