#!/usr/bin/env bash
set -euo pipefail

API="http://127.0.0.1:9191"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DAEMON_BIN="$REPO_ROOT/bin/ravelin-daemon"
ENGINE_BIN="$REPO_ROOT/bin/ravelin-engine"
POLICY="$REPO_ROOT/policy.yaml"
PY_APPLY="$REPO_ROOT/python/apply_rules.py"
PY_HONEY="$REPO_ROOT/python/honeypot.py"
HONEYPOT_LOG="/var/log/ravelin/honeypot.jsonl"
DAEMON_LOG="/tmp/ravelin-smoke-$$.log"

statuses=()
descriptions=()
reasons=()
FAILED=0
daemon_pid=""
daemon_started=0

summary() {
    printf '\n'
    printf '%-4s %-6s %s\n' "Step" "Result" "Description"
    printf '%-4s %-6s %s\n' "----" "------" "-----------"
    local i
    for i in "${!statuses[@]}"; do
        printf '%-4d %-6s %s' "$((i + 1))" "${statuses[$i]}" "${descriptions[$i]}"
        if [[ -n "${reasons[$i]}" ]]; then
            printf ' — %s' "${reasons[$i]}"
        fi
        printf '\n'
    done
}

pass() {
    statuses+=("PASS")
    descriptions+=("$1")
    reasons+=("")
    printf 'PASS %d: %s\n' "${#statuses[@]}" "$1"
}

fail() {
    statuses+=("FAIL")
    descriptions+=("$1")
    reasons+=("$2")
    printf 'FAIL %d: %s — %s\n' "${#statuses[@]}" "$1" "$2"
    FAILED=1
    exit "$FAILED"
}

count_lines() {
    local -a lines=()
    if [[ -f "$1" ]]; then
        mapfile -t lines < "$1"
    fi
    printf '%s' "${#lines[@]}"
}

last_line() {
    local -a lines=()
    if [[ -f "$1" ]]; then
        mapfile -t lines < "$1"
    fi
    if (( ${#lines[@]} == 0 )); then
        printf 'no output'
        return 0
    fi
    printf '%s' "${lines[$(( ${#lines[@]} - 1 ))]}"
}

snapshot_non_ravelin() {
    local tables="$1"
    local line family name
    while IFS= read -r line; do
        if [[ -z "$line" ]]; then
            continue
        fi
        if [[ "$line" == "table inet ravelin" ]]; then
            continue
        fi
        read -r _ family name <<< "$line"
        nft list table "$family" "$name" || return 1
    done <<< "$tables"
}

cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    if [[ -n "$daemon_pid" ]]; then
        local -a children=()
        if kill -0 "$daemon_pid" 2>/dev/null; then
            mapfile -t children < <(pgrep -P "$daemon_pid" 2>/dev/null || true)
            kill "$daemon_pid" 2>/dev/null || true
            local i
            for ((i = 0; i < 100; i++)); do
                if ! kill -0 "$daemon_pid" 2>/dev/null; then
                    break
                fi
                sleep 0.1
            done
            kill -9 "$daemon_pid" 2>/dev/null || true
        fi
        local child
        for child in "${children[@]}"; do
            kill -9 "$child" 2>/dev/null || true
        done
    fi
    nft delete table inet ravelin 2>/dev/null || true
    if (( daemon_started )); then
        rm -f "$HONEYPOT_LOG"
    fi
    rm -f "$DAEMON_LOG"
    summary
    exit "$rc"
}

if (( EUID != 0 )); then
    printf 'error: smoke_test.sh must run as root\n' >&2
    exit 1
fi

for dependency in curl jq nc nft python3 pgrep; do
    if ! command -v "$dependency" >/dev/null 2>&1; then
        printf 'error: missing dependency: %s\n' "$dependency" >&2
        exit 1
    fi
done

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p /run/ravelin /var/log/ravelin

apply_output=""
if ! apply_output="$(python3 "$PY_APPLY" --policy "$POLICY" 2>&1)"; then
    printf '%s\n' "$apply_output" >&2
    fail "apply rules and default-deny table" "apply_rules.py failed"
fi

tables_before="$(nft list tables)" || fail "apply rules and default-deny table" "nft list tables failed"
ravelin_before="$(nft list table inet ravelin)" || fail "apply rules and default-deny table" "table inet ravelin is missing"
if [[ "$ravelin_before" != *"policy drop"* ]]; then
    fail "apply rules and default-deny table" "table inet ravelin has no policy drop"
fi
non_ravelin_before="$(snapshot_non_ravelin "$tables_before")" || fail "apply rules and default-deny table" "could not snapshot non-ravelin nftables"
pass "apply rules and default-deny table"

[ -x "$DAEMON_BIN" ] || { echo "FAIL: $DAEMON_BIN not built — run make all first"; exit 1; }
[ -x "$ENGINE_BIN" ] || { echo "FAIL: $ENGINE_BIN not built — run make all first"; exit 1; }

if [[ ! -x "$DAEMON_BIN" ]]; then
    fail "start daemon and reach /health" "$DAEMON_BIN is not executable"
fi

"$DAEMON_BIN" --config "$POLICY" --engine "$ENGINE_BIN" --python "$REPO_ROOT/python" >"$DAEMON_LOG" 2>&1 &
daemon_pid=$!
daemon_started=1

healthy=0
deadline=$((SECONDS + 10))
while (( SECONDS < deadline )); do
    if curl -sf --max-time 1 "$API/health" >/dev/null 2>&1; then
        healthy=1
        break
    fi
    if ! kill -0 "$daemon_pid" 2>/dev/null; then
        break
    fi
    sleep 0.1
done
if (( healthy == 0 )); then
    fail "start daemon and reach /health" "no healthy response from $API; $(last_line "$DAEMON_LOG")"
fi
pass "start daemon and reach /health"

children_running=0
deadline=$((SECONDS + 5))
while (( SECONDS < deadline )); do
    if health="$(curl -sf --max-time 1 "$API/health" 2>/dev/null)"; then
        if jq -e '.engine.running == true and .honeypot.running == true' >/dev/null 2>&1 <<< "$health"; then
            children_running=1
            break
        fi
    fi
    sleep 0.1
done
if (( children_running == 0 )); then
    fail "engine and honeypot running" "/health did not report both children running"
fi
pass "engine and honeypot running"

if ! honeypot_port="$(python3 -c '
import sys
import yaml
with open(sys.argv[1], encoding="utf-8") as handle:
    policy = yaml.safe_load(handle) or {}
ports = (policy.get("honeypot") or {}).get("ports") or [2222]
print(ports[0])
' "$POLICY")"; then
    fail "honeypot accepts and logs a connection" "could not read honeypot port from $POLICY"
fi

before="$(count_lines "$HONEYPOT_LOG")"
connected=0
deadline=$((SECONDS + 5))
while (( SECONDS < deadline )); do
    if nc -z -w 1 127.0.0.1 "$honeypot_port" 2>/dev/null; then
        connected=1
        break
    fi
    sleep 0.2
done
if (( connected == 0 )); then
    fail "honeypot accepts and logs a connection" \
        "nc could not connect to 127.0.0.1:$honeypot_port within 5s"
fi
after="$before"
deadline=$((SECONDS + 2))
while (( SECONDS < deadline )); do
    after="$(count_lines "$HONEYPOT_LOG")"
    if (( after > before )); then
        break
    fi
    sleep 0.1
done
if (( after <= before )); then
    fail "honeypot accepts and logs a connection" "no new line in $HONEYPOT_LOG within 2s"
fi
pass "honeypot accepts and logs a connection"

health="$(curl -sf --max-time 2 "$API/health")" || fail "engine restarts after SIGKILL" "could not read /health"
engine_pid="$(jq -r '.engine.pid // empty' <<< "$health")"
if [[ ! "$engine_pid" =~ ^[0-9]+$ ]]; then
    fail "engine restarts after SIGKILL" "/health has no engine pid"
fi
restarts_before="$(jq -r '.engine.restarts // 0' <<< "$health")"
if ! kill -9 "$engine_pid" 2>/dev/null; then
    fail "engine restarts after SIGKILL" "could not kill engine pid $engine_pid"
fi
restarts_after="$restarts_before"
deadline=$((SECONDS + 5))
while (( SECONDS < deadline )); do
    if health="$(curl -sf --max-time 1 "$API/health" 2>/dev/null)"; then
        restarts_after="$(jq -r '.engine.restarts // 0' <<< "$health")"
        if (( restarts_after > restarts_before )); then
            break
        fi
    fi
    sleep 0.1
done
if (( restarts_after < 1 || restarts_after <= restarts_before )); then
    fail "engine restarts after SIGKILL" "restarts did not increase (before=$restarts_before after=$restarts_after)"
fi
pass "engine restarts after SIGKILL"

reload_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 -X POST "$API/rules/reload")" || reload_code=000
if [[ "$reload_code" != "200" ]]; then
    fail "POST /rules/reload returns 200" "HTTP $reload_code"
fi
pass "POST /rules/reload returns 200"

tables_after="$(nft list tables)" || fail "nftables outside ravelin unchanged" "nft list tables failed"
if [[ "$tables_after" != *"table inet ravelin"* ]]; then
    fail "nftables outside ravelin unchanged" "table inet ravelin is missing"
fi
non_ravelin_after="$(snapshot_non_ravelin "$tables_after")" || fail "nftables outside ravelin unchanged" "could not snapshot non-ravelin nftables"
if [[ "$non_ravelin_after" != "$non_ravelin_before" ]]; then
    fail "nftables outside ravelin unchanged" "non-ravelin nftables state changed"
fi
pass "nftables outside ravelin unchanged"

host_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H 'Host: evil.example' "$API/health")" || host_code=000
if [[ "$host_code" != "400" ]]; then
    fail "non-loopback Host header rejected" "HTTP $host_code"
fi
pass "non-loopback Host header rejected"

exit "$FAILED"
