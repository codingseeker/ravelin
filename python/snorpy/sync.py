import fcntl
import hashlib
import os
from contextlib import contextmanager
from dataclasses import dataclass, replace

from . import nft
from .denylist import load_ips
from .errors import NftError
from .rules import compile_rules, load_compiled_rules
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


def _diff_chains(current_chains, target_chains):
    cur_map = {item.get("name"): item for item in current_chains}
    tgt_map = {item.get("name"): item for item in target_chains}
    added = [name for name in sorted(tgt_map) if name not in cur_map]
    removed = [name for name in sorted(cur_map) if name not in tgt_map]
    modified = [
        name for name in sorted(set(cur_map) & set(tgt_map))
        if cur_map[name] != tgt_map[name]
    ]
    return {"added": added, "removed": removed, "modified": modified}


def _diff_rules(current_rules, target_rules):
    cur_encoded = [stable_json(item) for item in current_rules]
    tgt_encoded = [stable_json(item) for item in target_rules]
    cur_set = set(cur_encoded)
    tgt_set = set(tgt_encoded)
    added = [item for item, enc in zip(target_rules, tgt_encoded) if enc not in cur_set]
    removed = [item for item, enc in zip(current_rules, cur_encoded) if enc not in tgt_set]
    return {
        "added": added,
        "removed": removed,
        "current_count": len(current_rules),
        "target_count": len(target_rules),
    }


def _diff_compiled_rules(current_rules, target_rules):
    cur_map = {
        item.get("sid"): item for item in current_rules
        if isinstance(item, dict) and isinstance(item.get("sid"), int)
    }
    tgt_map = {
        item.get("sid"): item for item in target_rules
        if isinstance(item, dict) and isinstance(item.get("sid"), int)
    }
    added = sorted(sid for sid in tgt_map if sid not in cur_map)
    removed = sorted(sid for sid in cur_map if sid not in tgt_map)
    modified = sorted(
        sid for sid in set(cur_map) & set(tgt_map)
        if cur_map[sid] != tgt_map[sid]
    )
    return {
        "added_sids": added,
        "removed_sids": removed,
        "modified_sids": modified,
    }


def diff(options):
    """Compare current policy, compiled rules, and kernel state without mutating."""
    target = build_target(options)
    snapshot = nft.list_table(options.nft_path)
    target_state = nft.target_state(target.ruleset)
    snapshot_state = {
        "chains": snapshot.chains,
        "rules": snapshot.rules,
        "sets": snapshot.sets,
    }
    fingerprint_match = read_fingerprint(
        target.paths.fingerprint) == target.fingerprint
    kernel_match = snapshot.present and snapshot_state == target_state
    structural_match = (
        snapshot.present
        and nft.structural_state(snapshot_state) == nft.structural_state(target_state)
    )
    set_delta = nft.denylist_set_delta(snapshot_state, target_state)

    if not snapshot.present or not structural_match:
        apply_mode = "full_replace"
    elif not kernel_match:
        apply_mode = "incremental_set"
    elif not fingerprint_match:
        apply_mode = "metadata"
    else:
        apply_mode = "none"

    compiled_diff = _diff_compiled_rules(
        load_compiled_rules(target.paths.rules), target.rules)
    chains_diff = _diff_chains(snapshot.chains, target_state["chains"])
    rules_diff = _diff_rules(snapshot.rules, target_state["rules"])
    has_changes = (
        apply_mode != "none"
        or bool(compiled_diff["added_sids"])
        or bool(compiled_diff["removed_sids"])
        or bool(compiled_diff["modified_sids"])
    )
    return {
        "event": "diff",
        "kernel_table": "present" if snapshot.present else "missing",
        "apply_mode": apply_mode,
        "fingerprint_changed": not fingerprint_match,
        "has_changes": has_changes,
        "chains": chains_diff,
        "nft_rules": rules_diff,
        "denylist_sets": set_delta,
        "compiled_rules": compiled_diff,
    }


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
        snapshot_state = {
            "chains": snapshot.chains,
            "rules": snapshot.rules,
            "sets": snapshot.sets,
        }
        kernel_match = snapshot.present and snapshot_state == target_state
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

        if (snapshot.present
                and nft.structural_state(snapshot_state)
                == nft.structural_state(target_state)):
            delta = nft.denylist_set_delta(snapshot_state, target_state)
            if delta:
                nft.apply_set_delta(options.nft_path, delta)
                _write_outputs(target.paths, target)
                return _report(
                    target, "ok", "denylist_set_sync",
                    {"set_delta": delta})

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
