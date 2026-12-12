import os
import subprocess

from .listeners import active_tcp_listeners, find_port_collisions


def _default_run(cmd, timeout=2):
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, (proc.stdout or ""), (proc.stderr or "")
    except (OSError, subprocess.SubprocessError):
        return -1, "", ""


def check_listening_socket_conflicts(policy, listener_probe=None):
    """Detect active TCP listeners that collide with configured honeypot ports."""
    if not policy.honeypot.enabled:
        return []
    probe = listener_probe or active_tcp_listeners
    listeners = probe()
    collisions = find_port_collisions(
        policy.honeypot.bind, policy.honeypot.ports, listeners)
    severity = "blocker" if policy.honeypot.collision_policy == "fail" else "warning"
    return [
        {
            "port": port,
            "bind": policy.honeypot.bind,
            "existing_listener": listener_ip,
            "collision_policy": policy.honeypot.collision_policy,
            "severity": severity,
        }
        for port, listener_ip in collisions
    ]


def check_conflicting_firewall_managers(
    nft_path="nft",
    runner=None,
    path_exists=None,
):
    """Detect active firewalld, ufw, or Docker NAT/filter managers."""
    run = runner or _default_run
    exists = path_exists or os.path.exists
    conflicts = []

    def unit_active(unit):
        rc, out, _ = run(["systemctl", "is-active", unit])
        return rc == 0 and out.strip() == "active"

    # Check firewalld (hard blocker: competing host firewall manager)
    firewalld_reasons = []
    if unit_active("firewalld"):
        firewalld_reasons.append("systemd unit active")
    if exists("/run/firewalld.pid"):
        firewalld_reasons.append("/run/firewalld.pid present")
    if firewalld_reasons:
        conflicts.append({
            "manager": "firewalld",
            "severity": "blocker",
            "reasons": firewalld_reasons,
            "guidance": "disable firewalld or coordinate nftables table ownership",
        })

    # Check ufw (hard blocker: competing host firewall manager)
    ufw_reasons = []
    if unit_active("ufw"):
        ufw_reasons.append("systemd unit active")
    if exists("/run/ufw.lock"):
        ufw_reasons.append("/run/ufw.lock present")
    if ufw_reasons:
        conflicts.append({
            "manager": "ufw",
            "severity": "blocker",
            "reasons": ufw_reasons,
            "guidance": "disable ufw before enabling ravelin",
        })

    # Check Docker / container NAT managers (informational warning: verify forward rules)
    docker_reasons = []
    if unit_active("docker"):
        docker_reasons.append("systemd unit active")
    if exists("/run/docker.sock") or exists("/var/run/docker.sock"):
        docker_reasons.append("docker socket present")
    if exists("/sys/class/net/docker0"):
        docker_reasons.append("docker0 bridge present")
    if docker_reasons:
        conflicts.append({
            "manager": "docker",
            "severity": "warning",
            "reasons": docker_reasons,
            "guidance": "ravelin forward chain drops by default; ensure container NAT/forward rules are compatible",
        })

    # Inspect existing nftables tables if nft is runnable.
    rc, out, _ = run([nft_path, "list", "tables"])
    if rc == 0 and out:
        lowered = out.lower()
        seen = {item["manager"] for item in conflicts}
        for name, sev in (("firewalld", "blocker"), ("ufw", "blocker"), ("docker", "warning")):
            if name in lowered and name not in seen:
                conflicts.append({
                    "manager": name,
                    "severity": sev,
                    "reasons": [f"nftables table mentioning '{name}' present"],
                    "guidance": f"verify {name} nftables rules do not conflict with table inet ravelin",
                })

    return conflicts


def run_preflight(policy, nft_path="nft", listener_probe=None,
                  runner=None, path_exists=None):
    """Run socket-conflict and firewall/NAT manager pre-flight checks."""
    socket_conflicts = check_listening_socket_conflicts(
        policy, listener_probe=listener_probe)
    firewall_managers = check_conflicting_firewall_managers(
        nft_path=nft_path, runner=runner, path_exists=path_exists)
    blockers = []
    warnings = []
    errors = []

    for item in socket_conflicts:
        msg = (
            f"honeypot port {item['port']} ({item['bind']}) collides with "
            f"active listener {item['existing_listener']}"
        )
        if item["collision_policy"] == "fail":
            errors.append(msg)
            blockers.append(msg)
        else:
            warnings.append(f"{msg} (will be skipped)")

    for item in firewall_managers:
        msg = (
            f"conflicting firewall/NAT manager detected: {item['manager']} "
            f"({', '.join(item['reasons'])}) — {item['guidance']}"
        )
        if item.get("severity") == "blocker":
            blockers.append(msg)
        else:
            warnings.append(msg)

    return {
        "event": "preflight",
        "ok": len(errors) == 0,
        "has_blockers": len(blockers) > 0,
        "has_warnings": len(warnings) > 0,
        "has_conflicts": bool(socket_conflicts or firewall_managers),
        "blockers": blockers,
        "errors": errors,
        "warnings": warnings,
        "socket_conflicts": socket_conflicts,
        "firewall_managers": firewall_managers,
    }
