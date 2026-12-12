import argparse
import sys

from . import __version__
from .correlate import Correlator, CorrelatorConfig
from .errors import NftError, SnorpyError, ValidationError
from .honeypot import Honeypot, check_log_path, set_process_name
from .schema import load_policy
from .sync import ApplyOptions, apply, diff, report_validation_error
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
    parser.add_argument("--no-panic", action="store_true")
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


def main_apply(argv=None):
    args = parse_apply_args(argv)
    options = _options_from_args(
        args,
        dry_run=args.dry_run,
        validate_only=args.validate,
        panic_on_error=not args.no_panic,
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
    parser.add_argument("--banner", default="SSH-2.0-OpenSSH_9.3")
    parser.add_argument("--read-timeout-ms", type=int, default=2000)
    parser.add_argument("--max-read-bytes", type=int, default=512)
    parser.add_argument("--rate-limit-count", type=int, default=10)
    parser.add_argument("--rate-limit-window-seconds", type=int, default=60)
    return parser.parse_args(argv)


def main_honeypot(argv=None):
    args = parse_honeypot_args(argv)
    if args.read_timeout_ms <= 0 or args.max_read_bytes <= 0:
        sys.stderr.write("honeypot: timeouts and read sizes must be positive\n")
        return 2
    if args.rate_limit_count <= 0 or args.rate_limit_window_seconds <= 0:
        sys.stderr.write("honeypot: rate limits must be positive\n")
        return 2
    if not check_log_path(args.log):
        return 2
    set_process_name("snorpy-honeypot")
    banner = args.banner.encode("utf-8")
    if not banner.endswith(b"\n"):
        banner += b"\r\n"
    service = Honeypot(
        bind=args.bind,
        ports=args.ports,
        log_path=args.log,
        banner=banner,
        read_timeout=args.read_timeout_ms / 1000.0,
        max_read=args.max_read_bytes,
        rate_limit=args.rate_limit_count,
        rate_window=float(args.rate_limit_window_seconds),
    )
    try:
        import asyncio
        asyncio.run(service.run())
    except KeyboardInterrupt:
        return 0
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
    if (ttl <= 0 or max_entries <= 0 or args.apply_interval <= 0
            or min_hits <= 0 or hit_window <= 0
            or udp_min_hits <= 0 or udp_window <= 0):
        log_json({
            "event": "correlator_start",
            "status": "validation_error",
            "reason": "ttl, max, hit thresholds, windows, and apply interval must be positive",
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
        vpn_endpoints=policy.network_awareness.vpn_endpoints,
        roaming_seconds=policy.network_awareness.roaming_seconds,
        vpn_interfaces=policy.network_awareness.vpn_interfaces,
        trusted_interfaces=policy.network_awareness.trusted_interfaces,
    )
    return Correlator(config).run()


def main(argv=None):
    parser = argparse.ArgumentParser(description="snorpy control plane")
    parser.add_argument(
        "command",
        choices=("apply", "validate", "diff", "honeypot", "correlate", "net-mode"),
    )
    args, rest = parser.parse_known_args(argv)
    if args.command == "apply":
        return main_apply(rest)
    if args.command == "validate":
        return main_validate(rest)
    if args.command == "diff":
        return main_diff(rest)
    if args.command == "honeypot":
        return main_honeypot(rest)
    if args.command == "net-mode":
        return main_net_mode(rest)
    return main_correlate(rest)


def main_net_mode(argv=None):
    """Manage a bounded captive-portal marker consumed by operators."""
    import json
    import os
    import tempfile
    import time
    parser = argparse.ArgumentParser(description="set workstation network mode")
    parser.add_argument("mode", choices=("normal", "captive"))
    parser.add_argument("--seconds", type=int, default=180)
    parser.add_argument("--state", default="/run/ravelin/net-mode.json")
    args = parser.parse_args(argv)
    if args.mode == "captive" and not 1 <= args.seconds <= 3600:
        sys.stderr.write("net-mode: seconds must be between 1 and 3600\n")
        return 2
    try:
        if args.mode == "normal":
            try:
                os.unlink(args.state)
            except FileNotFoundError:
                pass
        else:
            parent = os.path.dirname(args.state)
            os.makedirs(parent, mode=0o755, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".net-mode-", dir=parent)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump({"mode": "captive", "expires": int(time.time()) + args.seconds}, handle)
                handle.write("\n")
            os.replace(tmp, args.state)
    except OSError as exc:
        sys.stderr.write(f"net-mode: {exc}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
