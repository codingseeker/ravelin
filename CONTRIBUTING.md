# Contributing to Ravelin

Ravelin is intentionally small and split across three languages. Keep changes
inside the layer that owns the behavior, and treat the contracts below as
frozen interfaces.

## Language ownership

This split is frozen. Do not move responsibilities between languages without
prior agreement in an issue.

| Layer | Language | Owns |
|---|---|---|
| NFQUEUE data plane | C | Packet parsing, SID matching, payload and threshold checks, JSONL alerts. |
| Supervisor and control plane | Go | The daemon, HTTP API, process supervision, runtime reconciliation, watchdog, and fsnotify. |
| Policy, rules, correlation, decoy | Python | Schema validation, rule compilation, nftables batches, denylist, correlation, and the standard-library honeypot. |

The Go daemon must build with `CGO_ENABLED=0`. The Python control plane may
use the standard library, PyYAML, and the `nft` CLI. Do not add a dependency
on the `nftables` Python bindings.

## Inter-layer contracts

Change any of these only with a documented decision in the pull request that
changes them.

1. `/etc/ravelin/policy.yaml` is the single source of truth for policy and
   rules.
2. `table inet ravelin` is the only table Ravelin may write. Its `input` and
   `forward` chains are always `drop`.
3. `inspect` is an input base chain at priority `-10` with policy `accept`,
   and it is the only chain containing the NFQUEUE rule.
4. `input` is an input base chain at priority `0` with policy `drop`.
5. The NFQUEUE rule uses `bypass`.
6. Snorpy writes `rules.json`, `runtime.json`, the denylist, and the
   fingerprint atomically.
7. The Go daemon reads `runtime.json` and does not parse YAML.
8. The C engine reads `rules.json` on start and `SIGHUP`, and emits one JSON
   object per line.
9. The honeypot logs JSON lines to its configured path.
10. The API binds a configurable loopback address and rejects unknown Host
    headers.

No component may weaken default-deny, replace the table without a single
atomic batch, or make the inspection engine the only enforcement point.

## Comments and documentation

Purposeful comments and docstrings are allowed when they explain a security
invariant, a schema, a non-obvious protocol detail, or why an apparently
redundant rule exists. Do not add decorative banners, commented-out code, or
comments that merely restate the next line. Design intent belongs in
`architecture.md` and `README.md`.

## Before opening a pull request

Run all of these from the repository root:

```sh
make all
go test ./...
go vet ./...
python3 -m unittest discover -s tests -v
bash -n scripts/*.sh
sudo scripts/smoke_test.sh
```

`make all` must build the C engine and the static Go daemon. The smoke test
must pass on a disposable Fedora or Debian/Ubuntu host; it needs root because
it applies and removes `table inet ravelin`.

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
- [ ] No inter-layer contract changed without prior agreement.
- [ ] Unknown policy keys and malformed rules fail closed.
- [ ] `make all` passes.
- [ ] `go test ./...` passes.
- [ ] `go vet ./...` passes.
- [ ] `python3 -m unittest discover -s tests -v` passes.
- [ ] `bash -n scripts/*.sh` passes.
- [ ] `sudo scripts/smoke_test.sh` passes on a disposable host.
- [ ] The fail-safe path still leaves nftables default-deny in force.
- [ ] Documentation and example configuration are updated.
- [ ] No telemetry, cloud calls, or new runtime dependencies were added.
