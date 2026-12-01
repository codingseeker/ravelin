#!/usr/bin/env bash
set -euo pipefail

DRY_RUN=0
ASSUME_YES=0

for arg in "$@"; do
    case "$arg" in
        --dry-run)
            DRY_RUN=1
            ;;
        --yes|-y)
            ASSUME_YES=1
            ;;
        -h|--help)
            printf 'usage: %s [--dry-run] [--yes]\n' "$0"
            exit 0
            ;;
        *)
            printf 'error: unknown argument: %s\n' "$arg" >&2
            exit 2
            ;;
    esac
done

run() {
    if (( DRY_RUN )); then
        printf '%q ' "$@"
        printf '\n'
    else
        "$@"
    fi
}

confirm() {
    if (( DRY_RUN || ASSUME_YES )); then
        return 0
    fi
    local reply
    if ! read -r -p "$1 [y/N] " reply; then
        return 1
    fi
    case "$reply" in
        y|Y|yes|YES|Yes)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

if (( EUID != 0 && ! DRY_RUN )); then
    printf 'error: uninstall.sh must run as root; try: sudo %s\n' "$0" >&2
    exit 1
fi

run systemctl disable --now ravelin ravelin-honeypot 2>/dev/null || true
run rm -rf /opt/ravelin

if confirm 'Remove /etc/ravelin (policy.yaml)?'; then
    run rm -rf /etc/ravelin
fi

run rm -rf /run/ravelin

if confirm 'Remove /var/log/ravelin (logs)?'; then
    run rm -rf /var/log/ravelin
fi

run rm -f /etc/systemd/system/ravelin.service /etc/systemd/system/ravelin-honeypot.service
run rm -f /etc/logrotate.d/ravelin
run systemctl daemon-reload

printf '%s\n' 'To remove the firewall table: sudo nft delete table inet ravelin'
