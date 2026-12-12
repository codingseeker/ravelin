import fcntl
import hashlib
import os
from contextlib import contextmanager
from dataclasses import dataclass, replace

from . import nft
from .denylist import load_ips
from .errors import NftError
from .rules import compile_rules
from .schema import load_policy
from .util import atomic_write, ensure_parent, log_json, read_text_if_exists, stable_json


@dataclass
class ApplyOptions:
    policy_path: str
    runtime_path: str = None
    rules_path: str = None
    denylist_path: str = None
    fingerprint_path: str = None
    lock_path: str = None
    alerts_path: str = None
    honeypot_log_path: str = None
    blocks_log_path: str = None
    nft_path: str = "nft"
    dry_run: bool = False
    validate_only: bool = False
    panic_on_error: bool = True


@dataclass
class Target:
    policy: object
    paths: object
    rules: list
    ruleset: dict
    rules_doc: dict
    runtime: dict
    fingerprint: str


def _effective_paths(policy, options):
    paths = policy.paths.with_overrides(
        runtime_dir=None,
        rules=options.rules_path,
        runtime=options.runtime_path,
        denylist=options.denylist_path,
        fingerprint=options.fingerprint_path,
        lock=options.lock_path,
        alerts=options.alerts_path,
        honeypot=options.honeypot_log_path,
        blocks=options.blocks_log_path,
    )
    paths.validate()
    return paths


def build_target(options, policy=None):
    if policy is None:
        policy = load_policy(options.policy_path)
    paths = _effective_paths(policy, options)
    policy = replace(policy, paths=paths)
    denylist = []
    if policy.autoblock.enabled:
        denylist = load_ips(paths.denylist, limit=policy.autoblock.max_entries)
    rules = compile_rules(policy.rules)
    ruleset = nft.build_ruleset(policy, denylist)
    fingerprint_doc = policy.fingerprint_dict(rules, denylist)
    fingerprint = hashlib.sha256(
        stable_json(fingerprint_doc).encode("utf-8")).hexdigest()
    runtime = policy.runtime_dict(fingerprint, len(rules))
    rules_doc = {
        "schema_version": 2,
        "generated_by": "snorpy",
        "rules": rules,
    }
    return Target(
        policy=policy,
        paths=paths,
        rules=rules,
        ruleset=ruleset,
        rules_doc=rules_doc,
        runtime=runtime,
        fingerprint=fingerprint,
    )


def read_fingerprint(path):
    text = read_text_if_exists(path)
    return text.strip() if text else None


@contextmanager
def exclusive_lock(path):
    ensure_parent(path)
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _write_outputs(paths, target):
    rules_text = stable_json(target.rules_doc, indent=2)
    runtime_text = stable_json(target.runtime, indent=2)
    written = False
    if read_text_if_exists(paths.rules) != rules_text:
        atomic_write(paths.rules, rules_text)
        written = True
    if read_text_if_exists(paths.runtime) != runtime_text:
        atomic_write(paths.runtime, runtime_text)
        written = True
    if read_fingerprint(paths.fingerprint) != target.fingerprint:
        atomic_write(paths.fingerprint, target.fingerprint + "\n", mode=0o600)
        written = True
    return written


def _report(target, status, reason, extra=None):
    result = {
        "event": "apply_rules",
        "status": status,
        "reason": reason,
        "table": nft.TABLE_NAME,
        "rule_count": len(target.rules),
        "ports_tcp": list(target.policy.allow_inbound_tcp),
        "ports_udp": list(target.policy.allow_inbound_udp),
        "engine": target.policy.engine.enabled,
        "fingerprint": target.fingerprint,
    }
    if extra:
        result.update(extra)
    return result


def _validation_report(target):
    return {
        "event": "validate",
        "ok": True,
        "schema_version": 2,
        "rules": len(target.rules),
        "engine": target.policy.engine.enabled,
        "honeypot": target.policy.honeypot.enabled,
        "autoblock": target.policy.autoblock.enabled,
        "warnings": list(target.policy.warnings),
    }


def validate(options):
    return _validation_report(build_target(options))


def apply(options):
    initial = build_target(options)
    if options.validate_only:
        return _validation_report(initial)
    if options.dry_run:
        return {
            "event": "apply_rules",
            "status": "dry_run",
            "reason": "not applied",
            "ruleset": initial.ruleset,
        }

    with exclusive_lock(initial.paths.lock):
        target = build_target(options)
        snapshot = nft.list_table(options.nft_path)
        target_state = nft.target_state(target.ruleset)
        kernel_match = snapshot.present and {
            "chains": snapshot.chains,
            "rules": snapshot.rules,
        } == target_state
        fingerprint_match = read_fingerprint(
            target.paths.fingerprint) == target.fingerprint

        if kernel_match and fingerprint_match:
            written = _write_outputs(target.paths, target)
            return _report(
                target, "skipped",
                "outputs_restored" if written else "unchanged",
                {"outputs_written": written})

        if kernel_match and not fingerprint_match:
            _write_outputs(target.paths, target)
            return _report(
                target, "reconciled",
                "kernel matches; metadata restored",
                {"outputs_written": True})

        try:
            nft.apply_batch(options.nft_path, target.ruleset, snapshot.present)
        except NftError:
            raise
        _write_outputs(target.paths, target)
        reason = "kernel_drift" if snapshot.present else "table_missing"
        return _report(target, "ok", reason)


def panic_if_needed(nft_path="nft"):
    try:
        snapshot = nft.list_table(nft_path)
    except NftError as exc:
        log_json({
            "event": "panic_apply",
            "status": "error",
            "reason": f"cannot inspect kernel table: {exc}",
        })
        return False
    if snapshot.present:
        log_json({
            "event": "panic_apply",
            "status": "skipped",
            "reason": "existing firewall table left unchanged",
        })
        return False
    try:
        nft.apply_batch(nft_path, nft.panic_ruleset(), False)
    except NftError as exc:
        log_json({
            "event": "panic_apply",
            "status": "error",
            "reason": str(exc),
        })
        return False
    log_json({
        "event": "panic_apply",
        "status": "ok",
        "reason": "invalid policy; minimal default-deny table installed",
    })
    return True


def report_validation_error(error, options):
    log_json({
        "event": "apply_rules",
        "status": "validation_error",
        "reason": str(error),
    })
    if options.panic_on_error:
        panic_if_needed(options.nft_path)
    return 1
