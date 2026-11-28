# systemd units

Two units are provided:

| Unit | Role |
|---|---|
| `ravelin.service` | Runs the Go supervisor, which starts the C engine and, when enabled, the honeypot. |
| `ravelin-honeypot.service` | Runs a standalone honeypot outside the Go supervisor. |

Run the honeypot under one unit only.

## Install locations

Fedora:

- Vendor units: `/usr/lib/systemd/system/`
- Local/admin overrides: `/etc/systemd/system/`

Debian/Ubuntu:

- `/etc/systemd/system/`

Arch:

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

## Supervisor-managed honeypot

`ravelin.service` starts `/opt/ravelin/bin/ravelin-daemon`. The daemon:

- launches `/opt/ravelin/bin/ravelin-engine`;
- launches the Python honeypot as a child when `honeypot.enabled: true` in
  `/etc/ravelin/policy.yaml`;
- restarts children with exponential backoff;
- reports child state through `GET http://127.0.0.1:9191/health`.

This is the simplest deployment: one unit, one restart policy, and the
honeypot state is visible through the supervisor's HTTP API.

## Standalone honeypot

`ravelin-honeypot.service` starts
`/opt/ravelin/bin/ravelin-honeypot --ports 2222 --log /var/log/ravelin/honeypot.jsonl`.
`ravelin-honeypot` is a thin wrapper script under `/opt/ravelin/bin/`; the
P7 `install.sh` creates it. The wrapper execs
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
  log_path: /var/log/ravelin/honeypot.jsonl
```

The trade-off:

- Supervisor-managed: integrated restart/backoff, one unit, `/health`
  visibility, but the honeypot is a child of the root daemon.
- Standalone: separate cgroup, transient unprivileged user, independent
  restart policy and lifecycle, but no supervisor health integration and a
  second unit to operate.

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

`RuntimeDirectory=` creates `/run/ravelin` (0755) for `rules.json` and
removes it when the unit stops. `LogsDirectory=` creates `/var/log/ravelin`
(0755) for `honeypot.jsonl` and keeps it across restarts. Both directives
exclude their paths from `ProtectSystem=strict`.

The standalone honeypot does not manage `/run/ravelin`. It never reads the
rules cache, and a second `RuntimeDirectory=ravelin` would delete the
supervisor's `rules.json` when the honeypot stops.

If you remove those directives, create the directories yourself and make
sure the service user can write them. `ReadWritePaths=` only grants access
inside the sandbox; it does not create missing paths.

## Hardening

Both units use:

- `NoNewPrivileges=true`
- `ProtectSystem=strict`
- `ProtectHome=true`
- `PrivateTmp=true`
- `ReadWritePaths` limited to the runtime and/or log directories

`ravelin.service` runs as `User=root` because it supervises the C engine and
the nftables workflow. `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW` makes
the required capabilities explicit.

The standalone honeypot uses `DynamicUser=yes` and binds only unprivileged
ports, so it needs no capabilities. It sets `CapabilityBoundingSet=` to the
empty set and does not set `AmbientCapabilities=`; the honeypot therefore
cannot use raw sockets or change firewall state.

## Verify

```sh
systemd-analyze verify systemd/ravelin.service
systemd-analyze verify systemd/ravelin-honeypot.service
```

On a Fedora host where `/opt/ravelin/bin/ravelin-daemon` and
`/opt/ravelin/bin/ravelin-honeypot` are installed, both commands exit 0 with
no output. The P7 `install.sh` installs the daemon and creates the honeypot
wrapper.

## nftables

`ravelin.service` is ordered after `nftables.service`. Install nftables from
the distribution if it is not already present:

```sh
sudo dnf install nftables
sudo apt install nftables
sudo pacman -S nftables
```

The base `table inet ravelin` default-deny policy is the safety net when the
C engine is down; the queue rule uses `bypass` so traffic continues through
normal nftables evaluation.
