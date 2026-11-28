# Contributing to Ravelin

Ravelin is intentionally small and split across three languages. Keep changes
inside the layer that owns the behavior, and treat the contracts below as
frozen interfaces.

## Language ownership

This split is frozen. Do not move responsibilities between languages without
prior agreement in an issue.

| Layer | Language | Owns |
|---|---|---|
| NFQUEUE data plane | C | The packet-inspection engine, the hot path, libnetfilter_queue, and per-verdict JSONL output. |
| Supervisor and control plane | Go | The daemon, HTTP control API, process supervision, restart policy, and rules-file watching. |
| Policy and decoy | Python | nftables rule application through the distro bindings, policy parsing, and the standard-library honeypot. |

The Go daemon must build with `CGO_ENABLED=0`. The honeypot must use only the
Python standard library. Do not install nftables with pip; use
`python3-nftables` on Fedora and Debian/Ubuntu, or `python-nftables` on Arch.

## Frozen inter-layer contracts

These contracts are frozen. A change to any of them needs an issue and
explicit agreement before code review.

1. `/etc/ravelin/policy.yaml` is the single source of truth for allow-rules.
2. `python/apply_rules.py` reads the policy, applies nftables rules, writes
   `/run/ravelin/rules.json`, and exits 0 on success or non-zero on failure.
3. The Go daemon watches `/run/ravelin/rules.json` with fsnotify and sends
   `SIGHUP` to the C engine when the file changes.
4. The C engine reads `/run/ravelin/rules.json` on start and on `SIGHUP`,
   binds NFQUEUE number 100, and emits one JSON object per line to stdout.
5. The Go daemon exposes HTTP on `127.0.0.1:9191` only.
6. The honeypot logs JSON lines to `/var/log/ravelin/honeypot.jsonl`.

The nftables table is `table inet ravelin`. No component may modify any other
nftables table. The queue rule uses `bypass`, and the nftables default-deny
policy must remain effective if the C engine exits.

## Before opening a pull request

Run both of these from the repository root:

```sh
make all
sudo scripts/smoke_test.sh
```

`make all` must build the C engine and the static Go daemon. The smoke test
must pass on a disposable Fedora or Debian/Ubuntu host; it needs root because
it applies and removes `table inet ravelin`. Also run:

```sh
bash -n scripts/*.sh
go vet ./...
```

State in the pull request which distribution and kernel you tested, and paste
the smoke-test summary. Do not submit a change that leaves the smoke test
failing or that weakens the fail-safe behavior.

## Commit style

- Use a short imperative subject, at most 72 characters, with no emojis.
- Write `Add NFQUEUE bypass fallback`, not `Added` or `Adds`.
- Keep one logical change per commit.
- Use the body to explain why the change is needed, not what the diff already
  shows.
- Reference the relevant issue in the body when one exists.

## Pull request checklist

- [ ] The change stays inside its owning language layer.
- [ ] No frozen contract changed without prior agreement.
- [ ] `make all` passes.
- [ ] `go vet ./...` passes.
- [ ] `bash -n scripts/*.sh` passes.
- [ ] `sudo scripts/smoke_test.sh` passes on a disposable host.
- [ ] The fail-safe path still leaves nftables default-deny in force.
- [ ] Documentation and example configuration are updated.
- [ ] No telemetry, cloud calls, or new runtime dependencies were added.
