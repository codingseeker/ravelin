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
    gcc
    make
    pkgconf-pkg-config
    golang
    libnetfilter_queue-devel
    libnfnetlink-devel
    libmnl-devel
    nftables
    python3
    python3-pyyaml
    python3-nftables
    jq
)

if (( EUID == 0 )); then
    run dnf install -y "${PACKAGES[@]}"
else
    run sudo dnf install -y "${PACKAGES[@]}"
fi
