#!/usr/bin/env bash
set -euo pipefail

SMOKE_LISTEN="${RAVELIN_SMOKE_LISTEN:-127.0.0.1:9191}"
SMOKE_QUEUE="${RAVELIN_SMOKE_QUEUE:-100}"
SMOKE_HONEYPOT_PORT="${RAVELIN_SMOKE_HONEYPOT_PORT:-2222}"
API="http://$SMOKE_LISTEN"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DAEMON_BIN="$REPO_ROOT/bin/ravelin-daemon"
ENGINE_BIN="$REPO_ROOT/bin/ravelin-engine"
POLICY="$REPO_ROOT/policy.yaml"
PY_VALIDATE="$REPO_ROOT/python/validate.py"
PY_APPLY="$REPO_ROOT/python/apply_rules.py"
SMOKE_WORK="$(mktemp -d /tmp/ravelin-smoke.XXXXXX)"
SMOKE_RUN_DIR="$SMOKE_WORK/run"
SMOKE_LOG_DIR="$SMOKE_WORK/log"
SMOKE_RUNTIME="$SMOKE_RUN_DIR/runtime.json"
SMOKE_FINGERPRINT="$SMOKE_RUN_DIR/.last-applied-fingerprint"
HONEYPOT_LOG="$SMOKE_LOG_DIR/honeypot.jsonl"
DAEMON_LOG="$SMOKE_WORK/daemon.log"
SMOKE_POLICY="$SMOKE_WORK/policy.yaml"
SMOKE_RULES_FILE="$SMOKE_WORK/smoke.rules"
INVALID_POLICY="$SMOKE_WORK/invalid.yaml"

statuses=()
descriptions=()
reasons=()
FAILED=0
daemon_pid=""
daemon_started=0
engine_pid=""
honeypot_pid=""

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

kill_group() {
    local pid="$1"
    [[ -n "$pid" ]] || return 0
    kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
    local i
    for ((i = 0; i < 100; i++)); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
}

cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    kill_group "$daemon_pid"
    if [[ -n "$engine_pid" ]] && kill -0 "$engine_pid" 2>/dev/null; then
        kill -KILL "$engine_pid" 2>/dev/null || true
    fi
    if [[ -n "$honeypot_pid" ]] && kill -0 "$honeypot_pid" 2>/dev/null; then
        kill -KILL "$honeypot_pid" 2>/dev/null || true
    fi
    nft delete table inet ravelin 2>/dev/null || true
    rm -rf "$SMOKE_WORK"
    summary
    exit "$rc"
}

if (( EUID != 0 )); then
    printf 'error: smoke_test.sh must run as root\n' >&2
    exit 1
fi

for dependency in curl jq nc nft python3 setsid; do
    if ! command -v "$dependency" >/dev/null 2>&1; then
        printf 'error: missing dependency: %s\n' "$dependency" >&2
        exit 1
    fi
done

[ -x "$DAEMON_BIN" ] || { echo "FAIL: $DAEMON_BIN not built — run make all first"; exit 1; }
[ -x "$ENGINE_BIN" ] || { echo "FAIL: $ENGINE_BIN not built — run make all first"; exit 1; }

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$SMOKE_RUN_DIR" "$SMOKE_LOG_DIR"

cat > "$SMOKE_RULES_FILE" <<EOF
alert tcp any any -> any $SMOKE_HONEYPOT_PORT (sid:2000001; rev:1; msg:"Smoke decoy banner"; content:"SSH-"; depth:64;)
EOF

python3 - "$POLICY" "$SMOKE_POLICY" "$SMOKE_RUN_DIR" "$SMOKE_LOG_DIR" \
    "$SMOKE_RULES_FILE" "$SMOKE_QUEUE" "$SMOKE_HONEYPOT_PORT" <<'PY'
import sys
import yaml

source, target, run_dir, log_dir, rules_file, queue_num, hp_port = sys.argv[1:]
with open(source, encoding="utf-8") as handle:
    doc = yaml.safe_load(handle)
doc.setdefault("engine", {})
doc["engine"]["enabled"] = True
doc["engine"]["queue_num"] = int(queue_num)
doc["engine"]["queue_bypass"] = True
doc["watchdog_seconds"] = 2
doc.setdefault("autoblock", {})
doc["autoblock"]["enabled"] = False
doc.setdefault("honeypot", {})
doc["honeypot"]["enabled"] = True
doc["honeypot"]["ports"] = [int(hp_port)]
doc["rule_files"] = [rules_file]
doc["paths"] = {
    "runtime_dir": run_dir,
    "rules": f"{run_dir}/rules.json",
    "runtime": f"{run_dir}/runtime.json",
    "denylist": f"{run_dir}/denylist.json",
    "fingerprint": f"{run_dir}/.last-applied-fingerprint",
    "lock": f"{run_dir}/apply.lock",
    "alerts": f"{log_dir}/alerts.jsonl",
    "honeypot": f"{log_dir}/honeypot.jsonl",
    "blocks": f"{log_dir}/blocks.jsonl",
}
with open(target, "w", encoding="utf-8") as handle:
    yaml.safe_dump(doc, handle, sort_keys=False)
PY

python3 - "$SMOKE_POLICY" "$INVALID_POLICY" <<'PY'
import sys
import yaml

source, target = sys.argv[1], sys.argv[2]
with open(source, encoding="utf-8") as handle:
    doc = yaml.safe_load(handle)
doc["default_policy"] = "accept"
with open(target, "w", encoding="utf-8") as handle:
    yaml.safe_dump(doc, handle, sort_keys=False)
PY

apply_policy() {
    python3 "$PY_APPLY" --policy "$1" --runtime "$SMOKE_RUNTIME" 2>&1
}

if ! apply_output="$(apply_policy "$SMOKE_POLICY")"; then
    printf '%s\n' "$apply_output" >&2
    fail "compile and apply policy" "apply_rules.py failed"
fi

ruleset="$(nft list table inet ravelin)" || fail "compile and apply policy" "table inet ravelin is missing"
if [[ "$ruleset" != *"policy drop"* ]]; then
    fail "compile and apply policy" "table inet ravelin has no policy drop"
fi
if ! grep -Eq 'hook input.*priority (filter )?- ?10.*policy accept' <<< "$ruleset"; then
    fail "compile and apply policy" "inspect chain must accept at priority -10"
fi
if ! grep -Eq 'hook input.*policy drop' <<< "$ruleset"; then
    fail "compile and apply policy" "input chain must drop"
fi
if ! grep -Eq "queue.*bypass.*$SMOKE_QUEUE" <<< "$ruleset"; then
    fail "compile and apply policy" "NFQUEUE rule must use a bypass queue"
fi
if ! jq -e '.rules | map(.sid) | index(2000001) != null' "$SMOKE_RUN_DIR/rules.json" >/dev/null 2>&1; then
    fail "compile and apply policy" "compiled rules.json missing Snort rule sid 2000001"
fi
pass "compile and apply policy with a two-chain default-deny ruleset"

before_invalid="$(nft list table inet ravelin)"
if python3 "$PY_VALIDATE" --policy "$INVALID_POLICY" >/dev/null 2>&1; then
    fail "invalid policy is rejected without changing the kernel" "validate accepted default_policy: accept"
fi
if apply_policy "$INVALID_POLICY" >/dev/null 2>&1; then
    fail "invalid policy is rejected without changing the kernel" "apply accepted an invalid policy"
fi
after_invalid="$(nft list table inet ravelin)"
if [[ "$before_invalid" != "$after_invalid" ]]; then
    fail "invalid policy is rejected without changing the kernel" "kernel table changed after an invalid policy"
fi
pass "invalid policy is rejected without changing the kernel"

rm -f "$SMOKE_FINGERPRINT"
nft delete table inet ravelin 2>/dev/null || true
if ! run1="$(apply_policy "$SMOKE_POLICY")"; then
    fail "apply is idempotent" "first apply failed"
fi
if ! run2="$(apply_policy "$SMOKE_POLICY")"; then
    fail "apply is idempotent" "second apply failed"
fi
if ! grep -q '"status":"ok"' <<< "$run1" || ! grep -q '"status":"skipped"' <<< "$run2"; then
    fail "apply is idempotent" "expected ok then skipped: $run1 / $run2"
fi
pass "apply is idempotent"

python3 "$PY_APPLY" --policy "$SMOKE_POLICY" --runtime "$SMOKE_RUNTIME" >/dev/null 2>&1 \
    || fail "start daemon and reach /health" "could not restore the ruleset"

setsid "$DAEMON_BIN" \
    --config "$SMOKE_POLICY" \
    --runtime "$SMOKE_RUNTIME" \
    --engine "$ENGINE_BIN" \
    --python "$REPO_ROOT/python" \
    --listen "$SMOKE_LISTEN" >"$DAEMON_LOG" 2>&1 &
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
        if jq -e '.engine.running == true and .honeypot.running == true and .default_deny == true' >/dev/null 2>&1 <<< "$health"; then
            children_running=1
            break
        fi
    fi
    sleep 0.1
done
if (( children_running == 0 )); then
    fail "engine and honeypot running" "/health did not report both children running with default-deny"
fi
engine_pid="$(jq -r '.engine.pid // empty' <<< "$health")"
honeypot_pid="$(jq -r '.honeypot.pid // empty' <<< "$health")"
pass "engine and honeypot running"

if ! validation="$(curl -sf --max-time 15 -X POST "$API/policy/validate")"; then
    fail "POST /policy/validate returns 200" "validation endpoint failed"
fi
if [[ "$(jq -r '.ok' <<< "$validation")" != "true" ]]; then
    fail "POST /policy/validate returns 200" "validation did not report ok"
fi
pass "POST /policy/validate returns 200"

reload_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 -X POST "$API/policy/reload")" || reload_code=000
if [[ "$reload_code" != "200" ]]; then
    fail "POST /policy/reload returns 200" "HTTP $reload_code"
fi
pass "POST /policy/reload returns 200"

honeypot_port="$(python3 -c '
import sys
import yaml
with open(sys.argv[1], encoding="utf-8") as handle:
    policy = yaml.safe_load(handle) or {}
ports = (policy.get("honeypot") or {}).get("ports") or [2222]
print(ports[0])
' "$SMOKE_POLICY")"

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

health="$(curl -sf --max-time 2 "$API/health")" || fail "watchdog restores a deleted table" "could not read /health"
engine_pid="$(jq -r '.engine.pid // empty' <<< "$health")"
nft delete table inet ravelin 2>/dev/null || true
restored=0
deadline=$((SECONDS + 20))
while (( SECONDS < deadline )); do
    if health="$(curl -sf --max-time 1 "$API/health" 2>/dev/null)"; then
        if [[ "$(jq -r '.default_deny // false' <<< "$health")" == "true" ]]; then
            restored=1
            break
        fi
    fi
    sleep 0.2
done
if (( restored == 0 )); then
    fail "watchdog restores a deleted table" "default-deny was not restored within 20s"
fi
pass "watchdog restores a deleted table"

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
if (( restarts_after <= restarts_before )); then
    fail "engine restarts after SIGKILL" "restarts did not increase (before=$restarts_before after=$restarts_after)"
fi
pass "engine restarts after SIGKILL"

host_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H 'Host: evil.example' "$API/health")" || host_code=000
if [[ "$host_code" != "400" ]]; then
    fail "non-loopback Host header rejected" "HTTP $host_code"
fi
pass "non-loopback Host header rejected"

if ! metrics="$(curl -sf --max-time 5 "$API/metrics")"; then
    fail "GET /metrics returns structured counters" "metrics endpoint failed"
fi
if ! jq -e 'has("packets_inspected") and has("alerts_emitted") and has("drops") and has("active_denylist_count") and (.child_restarts | has("total")) and (.reload | has("total"))' >/dev/null 2>&1 <<< "$metrics"; then
    fail "GET /metrics returns structured counters" "unexpected metrics payload: $metrics"
fi
pass "GET /metrics returns structured counters"

# Validate active server profiles and verify edge-web with admin_allow_cidrs, protected_ports, and safe-apply confirm.
for active_profile in edge-web app-node bastion; do
    if ! python3 "$PY_VALIDATE" --policy "$REPO_ROOT/profiles/$active_profile.yaml" >/dev/null 2>&1; then
        fail "server profile safe-apply reload and confirm" "active profile validation failed: profiles/$active_profile.yaml"
    fi
done

python3 - "$REPO_ROOT/profiles/edge-web.yaml" "$SMOKE_POLICY" "$SMOKE_RUN_DIR" \
    "$SMOKE_LOG_DIR" "$SMOKE_RULES_FILE" "$SMOKE_QUEUE" "$SMOKE_HONEYPOT_PORT" <<'PY'
import sys
import yaml

source, target, run_dir, log_dir, rules_file, queue_num, hp_port = sys.argv[1:]
with open(source, encoding="utf-8") as handle:
    doc = yaml.safe_load(handle)
hp_port_int = int(hp_port)
doc["admin_allow_cidrs"] = ["198.51.100.0/24"]
doc["protected_ports"] = {"tcp": [22], "udp": []}
doc.setdefault("allow", {})
inbound_tcp = [int(p) for p in (doc["allow"].get("inbound_tcp") or []) if int(p) != hp_port_int]
if 22 not in inbound_tcp:
    inbound_tcp.insert(0, 22)
doc["allow"]["inbound_tcp"] = inbound_tcp
doc.setdefault("engine", {})
doc["engine"]["queue_num"] = int(queue_num)
doc["watchdog_seconds"] = 2
doc.setdefault("honeypot", {})
doc["honeypot"]["ports"] = [hp_port_int]
doc["rule_files"] = [rules_file]
doc["paths"] = {
    "runtime_dir": run_dir,
    "rules": f"{run_dir}/rules.json",
    "runtime": f"{run_dir}/runtime.json",
    "denylist": f"{run_dir}/denylist.json",
    "fingerprint": f"{run_dir}/.last-applied-fingerprint",
    "lock": f"{run_dir}/apply.lock",
    "alerts": f"{log_dir}/alerts.jsonl",
    "honeypot": f"{log_dir}/honeypot.jsonl",
    "blocks": f"{log_dir}/blocks.jsonl",
}
with open(target, "w", encoding="utf-8") as handle:
    yaml.safe_dump(doc, handle, sort_keys=False)
PY

if ! safe_reload="$(curl -sf --max-time 15 -X POST "$API/policy/reload?safe=true&confirm_timeout=30")"; then
    fail "server profile safe-apply reload and confirm" "safe reload failed"
fi
if ! jq -e '.ok == true and .pending_confirmation == true' >/dev/null 2>&1 <<< "$safe_reload"; then
    fail "server profile safe-apply reload and confirm" "expected pending_confirmation=true: $safe_reload"
fi
if ! confirm_res="$(curl -sf --max-time 15 -X POST "$API/policy/confirm")"; then
    fail "server profile safe-apply reload and confirm" "confirm failed"
fi
if ! jq -e '.ok == true' >/dev/null 2>&1 <<< "$confirm_res"; then
    fail "server profile safe-apply reload and confirm" "unexpected confirm payload: $confirm_res"
fi
srv_ruleset="$(nft list table inet ravelin)" || fail "server profile safe-apply reload and confirm" "table missing"
if [[ "$srv_ruleset" != *"198.51.100.0/24"* ]] || [[ "$srv_ruleset" != *"dport 22"* && "$srv_ruleset" != *"dport { 22"* ]]; then
    fail "server profile safe-apply reload and confirm" "admin_allow_cidrs/protected_ports missing in kernel table"
fi
pass "server profile safe-apply reload and confirm"

exit "$FAILED"
