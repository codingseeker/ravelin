#!/usr/bin/env bash
set -euo pipefail

DRY_RUN=0

for arg in "$@"; do
    case "$arg" in
        --dry-run)
            DRY_RUN=1
            ;;
        -h|--help)
            printf 'usage: %s [--dry-run]\n' "$0"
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

PACKAGES=(
    base-devel
    pkgconf
    go
    libnetfilter_queue
    libnfnetlink
    libmnl
    nftables
    python
    python-pyyaml
    python-nftables
    jq
)

if (( EUID == 0 )); then
    run pacman -S --needed "${PACKAGES[@]}"
else
    run sudo pacman -S --needed "${PACKAGES[@]}"
fi
