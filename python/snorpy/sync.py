import fcntl
import hashlib
import ipaddress
import json
import os
import time
from contextlib import contextmanager
from dataclasses import dataclass, replace

from . import nft
from .denylist import load_ips
from .errors import NftError, ValidationError
from .listeners import active_ssh_connection
from .preflight import run_preflight
from .rules import compile_rules, load_compiled_rules
from .schema import load_policy
from .util import (
    atomic_write,
    canonical_ip_address,
    canonical_ip_network,
    ensure_parent,
    log_json,
    read_text_if_exists,
    stable_json,
)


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
    safe_apply: bool = False
    confirm_timeout: int = 0
    rollback_path: str = None
    preserve_active_ssh: bool = False
    strict_preflight: bool = False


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


def _filter_admin_cidrs(denylist, admin_allow_cidrs, extra_allow_cidrs=None):
    combined = list(admin_allow_cidrs or ()) + list(extra_allow_cidrs or ())
    if not combined or not denylist:
        return list(denylist)
    admin_nets = []
    for item in combined:
        try:
            admin_nets.append(canonical_ip_network(item))
        except ValueError:
            continue
    filtered = []
    for entry in denylist:
        try:
            net = canonical_ip_network(entry)
        except ValueError:
            continue
        if any(net.version == admin.version and net.overlaps(admin) for admin in admin_nets):
            continue
        filtered.append(str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net))
    return filtered


def _rule_targets_port(rule, port):
    if not rule.dport:
        return True
    for item in rule.dport:
        if isinstance(item, (tuple, list)) and len(item) == 2:
            if item[0] <= port <= item[1]:
                return True
        elif item == port:
            return True
    return False


def _check_active_ssh_safety(policy, options):
    if not (options.preserve_active_ssh or policy.reload.preserve_active_ssh):
        return None
    ssh = active_ssh_connection()
    if ssh is None:
        return None
    client_ip, server_port = ssh
    if server_port not in policy.allow_inbound_tcp:
        raise ValidationError(
            f"active SSH session port {server_port} is not in allow.inbound_tcp")
    client_addr = canonical_ip_address(client_ip)
    for cidr in policy.inline_drop:
        net = canonical_ip_network(cidr)
        if client_addr.version == net.version and client_addr in net:
            raise ValidationError(
                f"active SSH client {client_ip} is blocked by inline_drop ({cidr})")
    for rule in getattr(policy, "rules", ()):
        if getattr(rule, "action", None) not in ("drop", "block"):
            continue
        if getattr(rule, "proto", None) not in ("tcp", "any"):
            continue
        if not _rule_targets_port(rule, server_port):
            continue
        src = getattr(rule, "src", None)
        if src:
            for cidr in src:
                net = canonical_ip_network(cidr)
                if client_addr.version == net.version and client_addr in net:
                    raise ValidationError(
                        f"active SSH client {client_ip} on port {server_port} "
                        f"is blocked by rule sid {rule.sid}")
        else:
            has_dpi = bool(
                getattr(rule, "payload", None)
                or getattr(rule, "contents", None)
                or getattr(rule, "pcre", None)
            )
            if not has_dpi:
                raise ValidationError(
                    f"active SSH session port {server_port} is blocked by "
                    f"rule sid {rule.sid}")
    return client_ip, server_port


def rollback_file_path(paths, options):
    if options.rollback_path:
        return options.rollback_path
    return os.path.join(os.path.dirname(os.path.abspath(paths.runtime)), "rollback.json")


def build_target(options, policy=None):
    if policy is None:
        policy = load_policy(options.policy_path)
    paths = _effective_paths(policy, options)
    policy = replace(policy, paths=paths)
    active_ssh = _check_active_ssh_safety(policy, options)
    denylist = []
    if policy.autoblock.enabled:
        raw_denylist = load_ips(paths.denylist, limit=policy.autoblock.max_entries)
        extra_allow = [active_ssh[0]] if active_ssh is not None else None
        denylist = _filter_admin_cidrs(
            raw_denylist,
            policy.admin_allow_cidrs,
            extra_allow_cidrs=extra_allow,
        )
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


def _validation_report(target, nft_path="nft"):
    pf = run_preflight(target.policy, nft_path=nft_path)
    warnings = list(target.policy.warnings)
    warnings.extend(pf.get("warnings", []))
    return {
        "event": "validate",
        "ok": True,
        "schema_version": 2,
        "profile": target.policy.profile,
        "rules": len(target.rules),
        "engine": target.policy.engine.enabled,
        "honeypot": target.policy.honeypot.enabled,
        "autoblock": target.policy.autoblock.enabled,
        "warnings": warnings,
        "preflight": {
            "socket_conflicts": pf["socket_conflicts"],
            "firewall_managers": pf["firewall_managers"],
            "blockers": pf.get("blockers", []),
            "warnings": pf.get("warnings", []),
            "errors": pf["errors"],
        },
    }


def validate(options):
    return _validation_report(build_target(options), nft_path=options.nft_path)


def preflight(options, listener_probe=None, runner=None, path_exists=None):
    target = build_target(options)
    return run_preflight(
        target.policy,
        nft_path=options.nft_path,
        listener_probe=listener_probe,
        runner=runner,
        path_exists=path_exists,
    )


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


def _save_rollback_state(rb_path, snapshot, paths, target_fingerprint, confirm_timeout):
    prev_ruleset = nft.snapshot_to_ruleset(snapshot.raw) if snapshot.present else None
    payload = {
        "version": 1,
        "saved_at": time.time(),
        "deadline": (time.time() + confirm_timeout) if confirm_timeout > 0 else None,
        "target_fingerprint": target_fingerprint,
        "table_present": bool(snapshot.present),
        "ruleset": prev_ruleset,
        "rules_text": read_text_if_exists(paths.rules),
        "runtime_text": read_text_if_exists(paths.runtime),
        "fingerprint_text": read_text_if_exists(paths.fingerprint),
    }
    atomic_write(rb_path, stable_json(payload, indent=2), mode=0o600)
    return payload


def _restore_outputs_from_rollback(paths, payload):
    for file_path, key, mode in (
        (paths.rules, "rules_text", 0o644),
        (paths.runtime, "runtime_text", 0o644),
        (paths.fingerprint, "fingerprint_text", 0o600),
    ):
        content = payload.get(key)
        if content is not None:
            atomic_write(file_path, content, mode=mode)
        else:
            try:
                os.unlink(file_path)
            except OSError:
                pass


def _verify_applied_table(nft_path):
    after = nft.list_table(nft_path)
    if not after.present:
        raise NftError("post-apply verification failed: table inet ravelin missing")
    policies = {item.get("name"): item.get("policy") for item in after.chains}
    if policies.get("input") != "drop" or policies.get("forward") != "drop":
        raise NftError(
            "post-apply verification failed: input and forward chains must have policy drop")
    return after


def apply(options):
    initial = build_target(options)
    if options.validate_only:
        return _validation_report(initial, nft_path=options.nft_path)
    if options.dry_run:
        return {
            "event": "apply_rules",
            "status": "dry_run",
            "reason": "not applied",
            "ruleset": initial.ruleset,
        }

    if options.strict_preflight:
        pf = run_preflight(initial.policy, nft_path=options.nft_path)
        blockers = list(pf.get("blockers", []))
        if not blockers:
            blockers.extend(pf.get("errors", []))
            for manager in pf.get("firewall_managers", []):
                if manager.get("severity", "blocker") == "blocker":
                    blockers.append(f"conflicting firewall manager: {manager['manager']}")
        if blockers:
            raise ValidationError("pre-flight failed: " + "; ".join(blockers))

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
                {"outputs_written": written, "pending_confirmation": False})

        if kernel_match and not fingerprint_match:
            _write_outputs(target.paths, target)
            return _report(
                target, "reconciled",
                "kernel matches; metadata restored",
                {"outputs_written": True, "pending_confirmation": False})

        rb_path = rollback_file_path(target.paths, options)
        prev_ruleset = nft.snapshot_to_ruleset(snapshot.raw) if snapshot.present else None
        rollback_saved = None
        if options.safe_apply:
            rollback_saved = _save_rollback_state(
                rb_path, snapshot, target.paths, target.fingerprint,
                options.confirm_timeout,
            )

        if (snapshot.present
                and nft.structural_state(snapshot_state)
                == nft.structural_state(target_state)):
            delta = nft.denylist_set_delta(snapshot_state, target_state)
            if delta:
                nft.apply_set_delta(options.nft_path, delta)
                _write_outputs(target.paths, target)
                extra = {"set_delta": delta, "pending_confirmation": bool(options.safe_apply)}
                if options.safe_apply:
                    extra["rollback_path"] = rb_path
                    extra["confirm_timeout"] = options.confirm_timeout
                return _report(target, "ok", "denylist_set_sync", extra)

        try:
            nft.apply_batch(options.nft_path, target.ruleset, snapshot.present)
            _verify_applied_table(options.nft_path)
        except NftError as exc:
            if prev_ruleset and prev_ruleset.get("nftables"):
                try:
                    cur = nft.list_table(options.nft_path)
                    nft.apply_batch(options.nft_path, prev_ruleset, cur.present)
                except NftError:
                    pass
                if rollback_saved is not None:
                    _restore_outputs_from_rollback(target.paths, rollback_saved)
                    try:
                        os.unlink(rb_path)
                    except OSError:
                        pass
            raise NftError(f"{exc} (rolled back to previous table)") from exc

        _write_outputs(target.paths, target)
        reason = "kernel_drift" if snapshot.present else "table_missing"
        extra = {"pending_confirmation": bool(options.safe_apply)}
        if options.safe_apply:
            extra["rollback_path"] = rb_path
            extra["confirm_timeout"] = options.confirm_timeout
        return _report(target, "ok", reason, extra)


def confirm_apply(options):
    policy = load_policy(options.policy_path)
    paths = _effective_paths(policy, options)
    with exclusive_lock(paths.lock):
        rb_path = rollback_file_path(paths, options)
        existed = os.path.exists(rb_path)
        if existed:
            os.unlink(rb_path)
        return {
            "event": "confirm",
            "status": "ok",
            "confirmed": existed,
            "rollback_path": rb_path,
        }


def rollback_apply(options):
    policy = load_policy(options.policy_path)
    paths = _effective_paths(policy, options)
    with exclusive_lock(paths.lock):
        rb_path = rollback_file_path(paths, options)
        raw = read_text_if_exists(rb_path)
        if not raw:
            return {
                "event": "rollback",
                "status": "skipped",
                "reason": "no pending rollback snapshot",
                "rollback_path": rb_path,
            }
        try:
            payload = json.loads(raw)
        except ValueError as exc:
            raise NftError(f"corrupt rollback snapshot {rb_path}: {exc}") from exc
        current = nft.list_table(options.nft_path)
        if payload.get("table_present") and payload.get("ruleset"):
            nft.apply_batch(options.nft_path, payload["ruleset"], current.present)
        elif not payload.get("table_present") and current.present:
            nft.apply_batch(options.nft_path, {"nftables": []}, True)
        _restore_outputs_from_rollback(paths, payload)
        try:
            os.unlink(rb_path)
        except OSError:
            pass
        return {
            "event": "rollback",
            "status": "ok",
            "reason": "restored previous ruleset",
            "table_present": bool(payload.get("table_present")),
            "rollback_path": rb_path,
        }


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
