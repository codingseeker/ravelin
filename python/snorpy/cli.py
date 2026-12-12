import argparse
import json
import os
import select
import subprocess
import sys
import time

from . import __version__
from .correlate import Correlator, CorrelatorConfig
from .errors import NftError, SnorpyError, ValidationError
from .honeypot import Honeypot, check_log_path, set_process_name
from .schema import DEFAULT_MAX_LOG_BYTES, load_policy
from .sync import (
    ApplyOptions,
    apply,
    confirm_apply,
    diff,
    preflight,
    report_validation_error,
    rollback_apply,
)
from .util import log_json, stable_json


def _add_path_args(parser):
    parser.add_argument("--policy", default="/etc/ravelin/policy.yaml")
    parser.add_argument("--runtime", default=None)
    parser.add_argument("--rules", default=None)
    parser.add_argument("--denylist", default=None)
    parser.add_argument("--fingerprint", default=None)
    parser.add_argument("--lock", default=None)
    parser.add_argument("--alerts", default=None)
    parser.add_argument("--honeypot-log", default=None)
    parser.add_argument("--blocks-log", default=None)
    parser.add_argument("--nft", default="nft")


def parse_apply_args(argv=None):
    parser = argparse.ArgumentParser(description="compile and apply a ravelin policy")
    _add_path_args(parser)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--validate", action="store_true")
    parser.add_argument("--preflight", action="store_true",
                        help="run socket and firewall manager pre-flight checks")
    parser.add_argument("--strict-preflight", action="store_true",
                        help="fail apply if pre-flight detects conflicting listeners or firewall managers")
    parser.add_argument("--no-panic", action="store_true")
    parser.add_argument("--safe-apply", action="store_true")
    parser.add_argument("--confirm-timeout", type=int, default=60)
    parser.add_argument("--revert-after", type=int, default=0,
                        help="staged apply: auto-revert after N seconds unless confirmed")
    parser.add_argument("--rollback-file", default=None)
    parser.add_argument("--preserve-active-ssh", action="store_true")
    parser.add_argument("--wait", action="store_true",
                        help="wait for confirmation or auto-rollback on timeout")
    parser.add_argument("--confirm", action="store_true",
                        help="confirm a pending safe-apply reload")
    parser.add_argument("--rollback", action="store_true",
                        help="roll back to the saved pre-reload ruleset")
    parser.add_argument("--revert-timer", type=int, default=0,
                        help=argparse.SUPPRESS)
    parser.add_argument("--revert-expected-saved-at", type=float, default=0.0,
                        help=argparse.SUPPRESS)
    parser.add_argument("--version", action="version", version=__version__)
    return parser.parse_args(argv)


def _options_from_args(args, **extra):
    return ApplyOptions(
        policy_path=args.policy,
        runtime_path=args.runtime,
        rules_path=args.rules,
        denylist_path=args.denylist,
        fingerprint_path=args.fingerprint,
        lock_path=args.lock,
        alerts_path=args.alerts,
        honeypot_log_path=args.honeypot_log,
        blocks_log_path=args.blocks_log,
        nft_path=args.nft,
        **extra,
    )


def _wait_for_confirmation(options, timeout_seconds):
    deadline = time.monotonic() + max(1, timeout_seconds)
    rb_path = options.rollback_path
    sys.stderr.write(
        f"safe-apply active: press Enter or run 'confirm' within "
        f"{timeout_seconds}s to keep changes...\n")
    sys.stderr.flush()
    while time.monotonic() < deadline:
        if rb_path and not os.path.exists(rb_path):
            log_json({"event": "confirm", "status": "ok", "via": "external"})
            return 0
        if sys.stdin and not sys.stdin.closed:
            try:
                ready, _, _ = select.select([sys.stdin], [], [], 0.5)
            except (OSError, ValueError):
                ready = []
                time.sleep(0.5)
            if ready:
                line = sys.stdin.readline()
                if line:
                    report = confirm_apply(options)
                    log_json(report)
                    return 0
        else:
            time.sleep(0.5)
    report = rollback_apply(options)
    log_json(report)
    return 4


def _read_rollback_meta(rb_path):
    if not rb_path or not os.path.exists(rb_path):
        return None
    try:
        with open(rb_path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _run_revert_timer(args):
    rb_path = args.rollback_file
    expected_saved_at = float(getattr(args, "revert_expected_saved_at", 0.0) or 0.0)
    meta = _read_rollback_meta(rb_path)
    if rb_path and meta is None:
        return 0
    if not expected_saved_at and meta and meta.get("saved_at"):
        expected_saved_at = float(meta["saved_at"])
    deadline = None
    if meta and meta.get("deadline"):
        deadline = float(meta["deadline"])
    else:
        deadline = time.time() + max(0, int(args.revert_timer))

    while True:
        meta = _read_rollback_meta(rb_path) if rb_path else None
        if rb_path and meta is None:
            return 0
        if expected_saved_at and meta and meta.get("saved_at"):
            if abs(float(meta["saved_at"]) - expected_saved_at) > 1e-6:
                return 0
        if meta and meta.get("deadline"):
            deadline = float(meta["deadline"])
        remaining = deadline - time.time()
        if remaining <= 0:
            break
        time.sleep(min(0.5, remaining))

    if rb_path and not os.path.exists(rb_path):
        return 0
    try:
        rollback_apply(_options_from_args(args, rollback_path=rb_path))
    except (SnorpyError, OSError):
        return 3
    return 0


def _spawn_revert_timer(args, rb_path, timeout_seconds):
    py_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cmd = [
        sys.executable,
        os.path.join(py_root, "apply_rules.py"),
        "--policy", args.policy,
        "--nft", args.nft,
        "--revert-timer", str(timeout_seconds),
        "--rollback-file", rb_path,
    ]
    meta = _read_rollback_meta(rb_path)
    if meta and meta.get("saved_at"):
        cmd.extend(["--revert-expected-saved-at", repr(float(meta["saved_at"]))])
    if args.runtime:
        cmd.extend(["--runtime", args.runtime])
    if args.lock:
        cmd.extend(["--lock", args.lock])
    env = dict(os.environ)
    env["PYTHONPATH"] = py_root
    subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        env=env,
        close_fds=True,
    )


def main_apply(argv=None):
    args = parse_apply_args(argv)
    if args.revert_timer > 0:
        return _run_revert_timer(args)
    if args.confirm and args.rollback:
        sys.stderr.write("apply: use only one of --confirm or --rollback\n")
        return 2
    if args.confirm:
        return main_confirm(["--policy", args.policy, "--nft", args.nft]
                            + (["--runtime", args.runtime] if args.runtime else [])
                            + (["--lock", args.lock] if args.lock else [])
                            + (["--rollback-file", args.rollback_file] if args.rollback_file else []))
    if args.rollback:
        return main_rollback(["--policy", args.policy, "--nft", args.nft]
                             + (["--runtime", args.runtime] if args.runtime else [])
                             + (["--lock", args.lock] if args.lock else [])
                             + (["--rollback-file", args.rollback_file] if args.rollback_file else []))
    if args.preflight:
        return main_preflight(
            ["--policy", args.policy, "--nft", args.nft]
            + (["--strict"] if args.strict_preflight else [])
        )

    safe_apply = args.safe_apply or args.revert_after > 0
    confirm_timeout = args.revert_after if args.revert_after > 0 else max(0, args.confirm_timeout)

    options = _options_from_args(
        args,
        dry_run=args.dry_run,
        validate_only=args.validate,
        panic_on_error=not args.no_panic,
        safe_apply=safe_apply,
        confirm_timeout=confirm_timeout,
        rollback_path=args.rollback_file,
        preserve_active_ssh=args.preserve_active_ssh,
        strict_preflight=args.strict_preflight,
    )
    try:
        report = apply(options)
    except ValidationError as exc:
        return report_validation_error(exc, options)
    except NftError as exc:
        log_json({
            "event": "apply_rules",
            "status": "nft_error",
            "reason": str(exc),
        })
        return 3
    except SnorpyError as exc:
        log_json({
            "event": "apply_rules",
            "status": "error",
            "reason": str(exc),
        })
        return 3
    except OSError as exc:
        log_json({
            "event": "apply_rules",
            "status": "io_error",
            "reason": str(exc),
        })
        return 3
    if args.validate:
        sys.stdout.write(stable_json(report, indent=2))
        return 0
    if args.dry_run:
        sys.stdout.write(stable_json(report.get("ruleset", {}), indent=2))
        return 0
    log_json(report)
    if report.get("pending_confirmation"):
        rb_path = report.get("rollback_path") or args.rollback_file
        if args.wait:
            wait_options = _options_from_args(args, rollback_path=rb_path)
            return _wait_for_confirmation(wait_options, confirm_timeout)
        if args.revert_after > 0 and rb_path:
            _spawn_revert_timer(args, rb_path, args.revert_after)
    return 0


def main_preflight(argv=None):
    parser = argparse.ArgumentParser(description="check listening socket and firewall manager conflicts")
    _add_path_args(parser)
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args(argv)
    options = _options_from_args(args, validate_only=True, panic_on_error=False)
    try:
        report = preflight(options)
    except (ValidationError, SnorpyError, OSError) as exc:
        sys.stdout.write(stable_json({"event": "preflight", "ok": False, "error": str(exc)}, indent=2))
        return 1
    sys.stdout.write(stable_json(report, indent=2))
    if not report["ok"] or report.get("has_blockers") or (args.strict and report["has_conflicts"]):
        return 1
    return 0


def parse_confirm_or_rollback_args(argv=None, description=""):
    parser = argparse.ArgumentParser(description=description)
    _add_path_args(parser)
    parser.add_argument("--rollback-file", default=None)
    return parser.parse_args(argv)


def main_confirm(argv=None):
    args = parse_confirm_or_rollback_args(argv, "confirm a pending safe-apply reload")
    options = _options_from_args(args, rollback_path=args.rollback_file)
    try:
        report = confirm_apply(options)
    except (SnorpyError, OSError) as exc:
        log_json({"event": "confirm", "status": "error", "reason": str(exc)})
        return 3
    log_json(report)
    return 0


def main_rollback(argv=None):
    args = parse_confirm_or_rollback_args(argv, "rollback to saved pre-reload ruleset")
    options = _options_from_args(args, rollback_path=args.rollback_file)
    try:
        report = rollback_apply(options)
    except (SnorpyError, OSError) as exc:
        log_json({"event": "rollback", "status": "error", "reason": str(exc)})
        return 3
    log_json(report)
    return 0


def parse_validate_args(argv=None):
    parser = argparse.ArgumentParser(description="validate a ravelin policy")
    _add_path_args(parser)
    return parser.parse_args(argv)


def main_validate(argv=None):
    args = parse_validate_args(argv)
    options = _options_from_args(
        args,
        validate_only=True,
        panic_on_error=False,
    )
    try:
        report = apply(options)
    except ValidationError as exc:
        sys.stdout.write(stable_json({
            "event": "validate",
            "ok": False,
            "error": str(exc),
        }, indent=2))
        return 1
    except SnorpyError as exc:
        sys.stdout.write(stable_json({
            "event": "validate",
            "ok": False,
            "error": str(exc),
        }, indent=2))
        return 1
    except OSError as exc:
        sys.stdout.write(stable_json({
            "event": "validate",
            "ok": False,
            "error": str(exc),
        }, indent=2))
        return 1
    sys.stdout.write(stable_json(report, indent=2))
    return 0


def parse_diff_args(argv=None):
    parser = argparse.ArgumentParser(
        description="preview changes between current state and target policy")
    _add_path_args(parser)
    return parser.parse_args(argv)


def main_diff(argv=None):
    args = parse_diff_args(argv)
    options = _options_from_args(
        args,
        validate_only=True,
        panic_on_error=False,
    )
    try:
        report = diff(options)
    except ValidationError as exc:
        sys.stdout.write(stable_json({
            "event": "diff",
            "ok": False,
            "error": str(exc),
        }, indent=2))
        return 1
    except (SnorpyError, OSError) as exc:
        sys.stdout.write(stable_json({
            "event": "diff",
            "ok": False,
            "error": str(exc),
        }, indent=2))
        return 3
    sys.stdout.write(stable_json(report, indent=2))
    return 0


def parse_ports(value):
    ports = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            port = int(item)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"invalid port: {item}") from exc
        if port < 1 or port > 65535:
            raise argparse.ArgumentTypeError(f"invalid port: {item}")
        if port not in ports:
            ports.append(port)
    if not ports:
        raise argparse.ArgumentTypeError("at least one port is required")
    return ports


def parse_csv(value):
    return [item.strip() for item in value.split(",") if item.strip()]


def parse_honeypot_args(argv=None):
    parser = argparse.ArgumentParser(description="ravelin snorpy honeypot")
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--ports", type=parse_ports, default=[2222])
    parser.add_argument("--log", default="/var/log/ravelin/honeypot.jsonl")
    parser.add_argument("--banner", default=None)
    parser.add_argument("--banner-profile", default="")
    parser.add_argument("--read-timeout-ms", type=int, default=2000)
    parser.add_argument("--max-read-bytes", type=int, default=512)
    parser.add_argument("--rate-limit-count", type=int, default=10)
    parser.add_argument("--rate-limit-window-seconds", type=int, default=60)
    parser.add_argument("--role", default="generic")
    parser.add_argument("--collision-policy", choices=("fail", "skip"), default="fail")
    parser.add_argument("--max-connections", type=int, default=128)
    parser.add_argument("--max-log-bytes", type=int, default=DEFAULT_MAX_LOG_BYTES)
    return parser.parse_args(argv)


def main_honeypot(argv=None):
    args = parse_honeypot_args(argv)
    if args.read_timeout_ms <= 0 or args.max_read_bytes <= 0:
        sys.stderr.write("honeypot: timeouts and read sizes must be positive\n")
        return 2
    if args.rate_limit_count <= 0 or args.rate_limit_window_seconds <= 0:
        sys.stderr.write("honeypot: rate limits must be positive\n")
        return 2
    if args.max_connections <= 0 or args.max_log_bytes <= 0:
        sys.stderr.write("honeypot: max connections and max log bytes must be positive\n")
        return 2
    if not check_log_path(args.log):
        return 2
    set_process_name("snorpy-honeypot")
    service = Honeypot(
        bind=args.bind,
        ports=args.ports,
        log_path=args.log,
        banner=args.banner,
        banner_profile=args.banner_profile,
        read_timeout=args.read_timeout_ms / 1000.0,
        max_read=args.max_read_bytes,
        rate_limit=args.rate_limit_count,
        rate_window=float(args.rate_limit_window_seconds),
        role=args.role,
        collision_policy=args.collision_policy,
        max_connections=args.max_connections,
        max_log_bytes=args.max_log_bytes,
    )
    try:
        import asyncio
        asyncio.run(service.run())
    except KeyboardInterrupt:
        return 0
    except RuntimeError as exc:
        log_json({"event": "honeypot_error", "role": args.role, "reason": str(exc)})
        return 1
    return 0


def parse_correlate_args(argv=None):
    parser = argparse.ArgumentParser(description="ravelin alert correlator")
    _add_path_args(parser)
    parser.add_argument("--alerts-log", dest="alerts_log", default=None)
    parser.add_argument("--out", default=None)
    parser.add_argument("--event-log", default=None)
    parser.add_argument("--ttl", type=int, default=None)
    parser.add_argument("--max", type=int, default=None)
    parser.add_argument("--allowlist", default=None)
    parser.add_argument("--sources", default=None)
    parser.add_argument("--block-on-honeypot-tag", action="store_true")
    parser.add_argument("--min-hits", type=int, default=None)
    parser.add_argument("--hit-window-seconds", type=int, default=None)
    parser.add_argument(
        "--require-established",
        action=argparse.BooleanOptionalAction,
        default=None,
    )
    parser.add_argument("--udp-min-hits", type=int, default=None)
    parser.add_argument("--udp-window-seconds", type=int, default=None)
    parser.add_argument("--max-event-log-bytes", type=int, default=None)
    parser.add_argument("--subnet-dampen-threshold", type=int, default=None)
    parser.add_argument("--subnet-window-seconds", type=int, default=None)
    parser.add_argument(
        "--subnet-escalate",
        action=argparse.BooleanOptionalAction,
        default=None,
    )
    parser.add_argument("--cooldown-seconds", type=int, default=None)
    parser.add_argument("--repeat-ttl-multiplier", type=int, default=None)
    parser.add_argument("--max-ttl-seconds", type=int, default=None)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--no-apply", action="store_true")
    parser.add_argument("--apply-interval", type=float, default=5.0)
    return parser.parse_args(argv)


def main_correlate(argv=None):
    args = parse_correlate_args(argv)
    try:
        policy = load_policy(args.policy)
    except ValidationError as exc:
        log_json({
            "event": "correlator_start",
            "status": "validation_error",
            "reason": str(exc),
        })
        return 1
    ttl = args.ttl if args.ttl is not None else policy.autoblock.ttl_seconds
    max_entries = args.max if args.max is not None else policy.autoblock.max_entries
    min_hits = args.min_hits if args.min_hits is not None else policy.autoblock.min_hits
    hit_window = (
        args.hit_window_seconds
        if args.hit_window_seconds is not None
        else policy.autoblock.hit_window_seconds
    )
    udp_min_hits = (
        args.udp_min_hits
        if args.udp_min_hits is not None
        else policy.autoblock.udp_min_hits
    )
    udp_window = (
        args.udp_window_seconds
        if args.udp_window_seconds is not None
        else policy.autoblock.udp_window_seconds
    )
    require_established = (
        args.require_established
        if args.require_established is not None
        else policy.autoblock.require_established
    )
    max_event_log_bytes = (
        args.max_event_log_bytes
        if args.max_event_log_bytes is not None
        else policy.autoblock.max_event_log_bytes
    )
    subnet_dampen_threshold = (
        args.subnet_dampen_threshold
        if args.subnet_dampen_threshold is not None
        else policy.autoblock.subnet_dampen_threshold
    )
    subnet_window_seconds = (
        args.subnet_window_seconds
        if args.subnet_window_seconds is not None
        else policy.autoblock.subnet_window_seconds
    )
    subnet_escalate = (
        args.subnet_escalate
        if args.subnet_escalate is not None
        else policy.autoblock.subnet_escalate
    )
    cooldown_seconds = (
        args.cooldown_seconds
        if args.cooldown_seconds is not None
        else policy.autoblock.cooldown_seconds
    )
    repeat_ttl_multiplier = (
        args.repeat_ttl_multiplier
        if args.repeat_ttl_multiplier is not None
        else policy.autoblock.repeat_ttl_multiplier
    )
    max_ttl_seconds = (
        args.max_ttl_seconds
        if args.max_ttl_seconds is not None
        else policy.autoblock.max_ttl_seconds
    )
    if (ttl <= 0 or max_entries <= 0 or args.apply_interval <= 0
            or min_hits <= 0 or hit_window <= 0
            or udp_min_hits <= 0 or udp_window <= 0
            or max_event_log_bytes <= 0 or subnet_window_seconds <= 0
            or repeat_ttl_multiplier < 1 or max_ttl_seconds <= 0
            or subnet_dampen_threshold < 0 or cooldown_seconds < 0):
        log_json({
            "event": "correlator_start",
            "status": "validation_error",
            "reason": "ttl, max, hit thresholds, windows, log cap, and apply interval must be positive",
        })
        return 1
    sources = policy.autoblock.sources
    if args.sources is not None:
        sources = tuple(parse_csv(args.sources))
    allowlist = policy.autoblock.allowlist
    if args.allowlist is not None:
        from .util import normalize_networks
        try:
            allowlist = tuple(normalize_networks(
                parse_csv(args.allowlist), "allowlist"))
        except ValidationError as exc:
            log_json({
                "event": "correlator_start",
                "status": "validation_error",
                "reason": str(exc),
            })
            return 1
    config = CorrelatorConfig(
        honeypot_log=args.honeypot_log or policy.paths.honeypot,
        alerts_log=args.alerts_log or args.alerts or policy.paths.alerts,
        output_path=args.out or policy.paths.denylist,
        event_log=args.event_log or args.blocks_log or policy.paths.blocks,
        ttl=ttl,
        max_entries=max_entries,
        allowlist=allowlist,
        sources=tuple(sources),
        block_on_honeypot_tag=(
            args.block_on_honeypot_tag
            or policy.autoblock.block_on_honeypot_tag),
        dry_run=args.dry_run or policy.autoblock.dry_run,
        apply_enabled=not args.no_apply,
        apply_interval=args.apply_interval,
        policy_path=args.policy,
        nft_path=args.nft,
        runtime_path=args.runtime,
        rules_path=args.rules,
        denylist_path=args.denylist or (args.out or policy.paths.denylist),
        fingerprint_path=args.fingerprint,
        lock_path=args.lock,
        min_hits=min_hits,
        hit_window_seconds=hit_window,
        require_established=require_established,
        udp_min_hits=udp_min_hits,
        udp_window_seconds=udp_window,
        admin_allow_cidrs=policy.admin_allow_cidrs,
        max_event_log_bytes=max_event_log_bytes,
        subnet_dampen_threshold=subnet_dampen_threshold,
        subnet_window_seconds=subnet_window_seconds,
        subnet_escalate=subnet_escalate,
        cooldown_seconds=cooldown_seconds,
        repeat_ttl_multiplier=repeat_ttl_multiplier,
        max_ttl_seconds=max_ttl_seconds,
    )
    return Correlator(config).run()


def main(argv=None):
    parser = argparse.ArgumentParser(description="snorpy control plane")
    parser.add_argument(
        "command",
        choices=("apply", "validate", "diff", "preflight", "confirm", "rollback", "honeypot", "correlate"),
    )
    args, rest = parser.parse_known_args(argv)
    if args.command == "apply":
        return main_apply(rest)
    if args.command == "validate":
        return main_validate(rest)
    if args.command == "diff":
        return main_diff(rest)
    if args.command == "preflight":
        return main_preflight(rest)
    if args.command == "confirm":
        return main_confirm(rest)
    if args.command == "rollback":
        return main_rollback(rest)
    if args.command == "honeypot":
        return main_honeypot(rest)
    return main_correlate(rest)


if __name__ == "__main__":
    sys.exit(main())
