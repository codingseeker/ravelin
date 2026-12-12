#!/usr/bin/env bash
set -euo pipefail

DRY_RUN=0
ENABLE_BOOT=0
PROFILE="standard"

while (( $# > 0 )); do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --enable)
            ENABLE_BOOT=1
            shift
            ;;
        --profile)
            if (( $# < 2 )); then
                printf 'error: --profile requires an argument\n' >&2
                exit 2
            fi
            PROFILE="$2"
            shift 2
            ;;
        --profile=*)
            PROFILE="${1#--profile=}"
            shift
            ;;
        -h|--help)
            printf 'usage: %s [--dry-run] [--enable] [--profile standard|edge-web|app-node|bastion]\n' "$0"
            exit 0
            ;;
        *)
            printf 'error: unknown argument: %s\n' "$1" >&2
            exit 2
            ;;
    esac
done

case "$PROFILE" in
    standard|edge-web|app-node|bastion)
        ;;
    server-edge)
        printf 'note: profile server-edge is deprecated; using edge-web\n' >&2
        PROFILE="edge-web"
        ;;
    server-internal)
        printf 'note: profile server-internal is deprecated; using app-node\n' >&2
        PROFILE="app-node"
        ;;
    *)
        printf 'error: unknown profile: %s (expected standard, edge-web, app-node, or bastion)\n' "$PROFILE" >&2
        exit 2
        ;;
esac

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

run() {
    if (( DRY_RUN )); then
        printf '%q ' "$@"
        printf '\n'
    else
        "$@"
    fi
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

if (( EUID != 0 && ! DRY_RUN )); then
    die "install.sh must run as root; try: sudo $0"
fi

for binary in bin/ravelin-daemon bin/ravelin-engine; do
    if [[ ! -f "$ROOT/$binary" ]]; then
        if (( DRY_RUN )); then
            printf 'warning: %s is missing; run make all before installing\n' "$ROOT/$binary" >&2
        else
            die "$ROOT/$binary is missing; run make all first"
        fi
    fi
done

run install -d -m 0755 /opt/ravelin /opt/ravelin/bin /opt/ravelin/python /opt/ravelin/python/snorpy
run install -d -m 0755 /etc/ravelin /run/ravelin /var/log/ravelin
run install -m 0755 "$ROOT/bin/ravelin-daemon" /opt/ravelin/bin/ravelin-daemon
run install -m 0755 "$ROOT/bin/ravelin-engine" /opt/ravelin/bin/ravelin-engine

for module in "$ROOT"/python/*.py; do
    run install -m 0644 "$module" /opt/ravelin/python/
done

for module in "$ROOT"/python/snorpy/*.py; do
    run install -m 0644 "$module" /opt/ravelin/python/snorpy/
done

if [[ -d "$ROOT/profiles" ]]; then
    run install -d -m 0755 /opt/ravelin/profiles
    for preset in "$ROOT"/profiles/*.yaml; do
        if [[ -f "$preset" ]]; then
            run install -m 0644 "$preset" /opt/ravelin/profiles/
        fi
    done
fi

POLICY_SRC="$ROOT/policy.yaml"
if [[ "$PROFILE" != "standard" ]]; then
    POLICY_SRC="$ROOT/profiles/$PROFILE.yaml"
    [[ -f "$POLICY_SRC" ]] || die "profile policy missing: $POLICY_SRC"
fi

if [[ -e /etc/ravelin/policy.yaml ]]; then
    printf 'keeping existing /etc/ravelin/policy.yaml\n'
else
    run install -m 0644 "$POLICY_SRC" /etc/ravelin/policy.yaml
fi

if (( DRY_RUN )); then
    printf 'cat > /opt/ravelin/bin/ravelin-honeypot <<%s\n' "'EOF'"
    printf '%s\n' '#!/usr/bin/env bash' 'exec python3 /opt/ravelin/python/honeypot.py "$@"' 'EOF'
    printf 'chmod 0755 /opt/ravelin/bin/ravelin-honeypot\n'
else
    cat > /opt/ravelin/bin/ravelin-honeypot <<'EOF'
#!/usr/bin/env bash
exec python3 /opt/ravelin/python/honeypot.py "$@"
EOF
    chmod 0755 /opt/ravelin/bin/ravelin-honeypot
fi

run install -m 0644 "$ROOT/systemd/ravelin.service" /etc/systemd/system/ravelin.service
run install -m 0644 "$ROOT/systemd/ravelin-honeypot.service" /etc/systemd/system/ravelin-honeypot.service
run install -m 0644 "$ROOT/systemd/ravelin.logrotate" /etc/logrotate.d/ravelin
run systemctl daemon-reload

if (( ENABLE_BOOT )); then
    run systemctl enable nftables.service 2>/dev/null || true
    run systemctl enable --now ravelin.service
fi

printf '\nNext steps:\n'
printf '  sudo systemctl enable --now nftables ravelin\n'
printf '  sudo systemctl enable --now ravelin-honeypot\n'
printf '  enable ravelin-honeypot only if the supervisor-managed honeypot is disabled\n'
