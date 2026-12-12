package orchestrator

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codingseeker/ravelin/internal/runtimeconfig"
)

func writeRuntime(t *testing.T, mutate func(*runtimeconfig.Runtime)) string {
	t.Helper()
	config := runtimeconfig.Runtime{
		Version:    2,
		PolicyPath: "/etc/ravelin/policy.yaml",
		Paths: runtimeconfig.Paths{
			RuntimeDir:  "/run/ravelin",
			Rules:       "/run/ravelin/rules.json",
			Runtime:     "/run/ravelin/runtime.json",
			Denylist:    "/run/ravelin/denylist.json",
			Fingerprint: "/run/ravelin/.last-applied-fingerprint",
			Lock:        "/run/ravelin/apply.lock",
			Alerts:      "/var/log/ravelin/alerts.jsonl",
			Honeypot:    "/var/log/ravelin/honeypot.jsonl",
			Blocks:      "/var/log/ravelin/blocks.jsonl",
		},
		Engine: runtimeconfig.Engine{
			Enabled:     false,
			QueueNum:    100,
			QueueBypass: true,
			MaxQueueLen: 4096,
			RulesPath:   "/run/ravelin/rules.json",
			AlertsPath:  "/var/log/ravelin/alerts.jsonl",
		},
		Honeypot: runtimeconfig.Honeypot{
			Enabled:                false,
			Bind:                   "0.0.0.0",
			Ports:                  []int{2222},
			Banner:                 "SSH-2.0-OpenSSH_9.3",
			ReadTimeoutMS:          2000,
			MaxReadBytes:           512,
			RateLimitCount:         10,
			RateLimitWindowSeconds: 60,
			OpenFirewall:           true,
			LogPath:                "/var/log/ravelin/honeypot.jsonl",
		},
		Autoblock: runtimeconfig.Autoblock{
			Enabled:            false,
			TTLSeconds:         3600,
			MaxEntries:         10000,
			Allowlist:          []string{},
			Sources:            []string{"honeypot", "alerts"},
			MinHits:            1,
			HitWindowSeconds:   60,
			RequireEstablished: true,
			UDPMinHits:         3,
			UDPWindowSeconds:   60,
			DenylistPath:       "/run/ravelin/denylist.json",
			EventLogPath:       "/var/log/ravelin/blocks.jsonl",
		},
		WatchdogSeconds: 30,
		RuleCount:       0,
		Fingerprint:     "abc",
	}
	if mutate != nil {
		mutate(&config)
	}
	path := filepath.Join(t.TempDir(), "runtime.json")
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNewRejectsMissingEngineWhenEnabled(t *testing.T) {
	runtimePath := writeRuntime(t, func(c *runtimeconfig.Runtime) {
		c.Engine.Enabled = true
	})
	_, err := New("/etc/ravelin/policy.yaml", runtimePath, "/nonexistent/engine", t.TempDir())
	if err == nil {
		t.Fatal("expected an error when the engine binary is missing")
	}
	if !strings.Contains(err.Error(), "engine") {
		t.Errorf("error should mention the engine: %v", err)
	}
}

func TestNewAllowsDisabledComponents(t *testing.T) {
	runtimePath := writeRuntime(t, nil)
	manager, err := New("/etc/ravelin/policy.yaml", runtimePath,
		"/nonexistent/engine", t.TempDir())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if manager.EngineEnabled() || manager.HoneypotEnabled() || manager.AutoblockEnabled() {
		t.Error("all optional components should be disabled")
	}
}

func TestEngineCommandUsesRuntimeConfig(t *testing.T) {
	runtimePath := writeRuntime(t, func(c *runtimeconfig.Runtime) {
		c.Engine.QueueNum = 4242
		c.Engine.MaxQueueLen = 512
	})
	manager, err := New("/etc/ravelin/policy.yaml", runtimePath,
		"/nonexistent/engine", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := manager.engineCommand()
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(cmd.Args, " ")
	for _, want := range []string{
		"--queue 4242",
		"--rules /run/ravelin/rules.json",
		"--alerts /var/log/ravelin/alerts.jsonl",
		"--max-queue-len 512",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("engine command missing %q: %s", want, joined)
		}
	}
}

func TestRuntimeConfigRejectsDisabledBypass(t *testing.T) {
	runtimePath := writeRuntime(t, func(c *runtimeconfig.Runtime) {
		c.Engine.Enabled = true
		c.Engine.QueueBypass = false
	})
	_, err := runtimeconfig.Load(runtimePath)
	if err == nil {
		t.Fatal("expected an error for a non-bypass queue")
	}
}

func TestJoinStrings(t *testing.T) {
	if got := joinStrings([]string{"22", "80", "443"}, ","); got != "22,80,443" {
		t.Errorf("unexpected join: %s", got)
	}
	if got := joinStrings(nil, ","); got != "" {
		t.Errorf("unexpected join for empty: %s", got)
	}
}

func TestManagedStartFailureAllowsImmediateStop(t *testing.T) {
	m := newManaged("broken", func() (*exec.Cmd, error) {
		return exec.Command("/nonexistent-binary-ravelin-test"), nil
	})
	if err := m.Start(); err == nil {
		t.Fatal("expected start failure")
	}
	done := make(chan struct{})
	go func() {
		m.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("Stop blocked after failed Start")
	}
}

func TestNewWithOptionsPropagatesCustomBinaries(t *testing.T) {
	runtimePath := writeRuntime(t, nil)
	manager, err := NewWithOptions(Options{
		Config:      "/etc/ravelin/policy.yaml",
		RuntimePath: runtimePath,
		EnginePath:  "/nonexistent/engine",
		PythonPath:  t.TempDir(),
		PythonBin:   "/custom/python3",
		NftPath:     "/custom/nft",
	})
	if err != nil {
		t.Fatal(err)
	}
	if manager.NftPath() != "/custom/nft" {
		t.Errorf("expected custom nft path, got %s", manager.NftPath())
	}
	if manager.commandOptions().PythonBin != "/custom/python3" {
		t.Errorf("expected custom python bin, got %s", manager.commandOptions().PythonBin)
	}
}

func TestReconcileUpdatesRuntimeAndStopsRemovedChild(t *testing.T) {
	runtimePath := writeRuntime(t, func(c *runtimeconfig.Runtime) {
		c.WatchdogSeconds = 0
	})
	manager, err := New("/etc/ravelin/policy.yaml", runtimePath,
		"/nonexistent/engine", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	updated := manager.snapshot()
	updated.WatchdogSeconds = 15
	data, err := json.Marshal(updated)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(runtimePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.reconcile(); err != nil {
		t.Fatal(err)
	}
	if got := manager.ReloadReport().WatchdogSeconds; got != 15 {
		t.Errorf("expected reconciled watchdog_seconds 15, got %d", got)
	}
}

func TestManagerMetricsReadsStatsDenylistAndFallbackAlerts(t *testing.T) {
	tmp := t.TempDir()
	denylistPath := filepath.Join(tmp, "denylist.json")
	alertsPath := filepath.Join(tmp, "alerts.jsonl")
	statsPath := filepath.Join(tmp, "engine-stats.json")

	if err := os.WriteFile(denylistPath, []byte(`{
		"version": 2,
		"entries": [
			{"ip": "203.0.113.1", "expires": 4000000000},
			{"ip": "203.0.113.2", "expires": 100},
			{"ip": "203.0.113.3", "expires": 4000000000}
		]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(alertsPath, []byte(
		"{\"event\":\"alert\",\"verdict\":\"ACCEPT\"}\n"+
			"{\"event\":\"alert\",\"verdict\":\"DROP\"}\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	runtimePath := writeRuntime(t, func(c *runtimeconfig.Runtime) {
		c.Paths.RuntimeDir = tmp
		c.Paths.Denylist = denylistPath
		c.Paths.Alerts = alertsPath
	})
	manager, err := New("/etc/ravelin/policy.yaml", runtimePath, "/nonexistent/engine", tmp)
	if err != nil {
		t.Fatal(err)
	}

	// Without engine-stats.json, Metrics falls back to scanning alerts.jsonl.
	m1 := manager.Metrics()
	if m1.AlertsEmitted != 2 || m1.Drops != 1 || m1.ActiveDenylistCount != 2 {
		t.Fatalf("unexpected fallback metrics: %+v", m1)
	}

	// With engine-stats.json present, Metrics uses engine counters directly.
	if err := os.WriteFile(statsPath, []byte(
		`{"packets_inspected":123,"alerts_emitted":4,"packets_dropped":2,"queue_overruns":5,"reload_count":3,"reload_errors":1,"last_reload_ok":false,"last_reload_error":"bad json"}`+"\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	m2 := manager.Metrics()
	if m2.PacketsInspected != 123 || m2.AlertsEmitted != 4 || m2.Drops != 2 ||
		m2.QueueOverruns != 5 || m2.ActiveDenylistCount != 2 ||
		m2.Reload.EngineReloads != 3 || m2.Reload.EngineReloadErrors != 1 {
		t.Fatalf("unexpected engine stats metrics: %+v", m2)
	}
	rs := manager.ReloadStatus()
	if rs.EngineReloadCount != 3 || rs.EngineReloadErrors != 1 || rs.EngineLastReloadOK || rs.EngineLastReloadErr != "bad json" {
		t.Fatalf("unexpected reload status: %+v", rs)
	}
}

func TestServerCommandFlagsPropagateBoundedLimitsAndRole(t *testing.T) {
	runtimePath := writeRuntime(t, func(c *runtimeconfig.Runtime) {
		c.Engine.MaxAlertsBytes = 1048576
		c.Honeypot.Role = "edge"
		c.Honeypot.CollisionPolicy = "skip"
		c.Honeypot.MaxConnections = 64
		c.Honeypot.MaxLogBytes = 2097152
		c.Autoblock.MaxEventLogBytes = 3145728
	})
	manager, err := New("/etc/ravelin/policy.yaml", runtimePath, "/nonexistent/engine", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	engCmd, err := manager.engineCommand()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(engCmd.Args, " "), "--max-alerts-bytes 1048576") {
		t.Fatalf("engine command missing --max-alerts-bytes: %v", engCmd.Args)
	}
	hpCmd, err := manager.honeypotCommand()
	if err != nil {
		t.Fatal(err)
	}
	hpJoined := strings.Join(hpCmd.Args, " ")
	for _, want := range []string{
		"--role edge",
		"--collision-policy skip",
		"--max-connections 64",
		"--max-log-bytes 2097152",
	} {
		if !strings.Contains(hpJoined, want) {
			t.Fatalf("honeypot command missing %q: %s", want, hpJoined)
		}
	}
	corCmd, err := manager.correlatorCommand()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(corCmd.Args, " "), "--max-event-log-bytes 3145728") {
		t.Fatalf("correlator command missing --max-event-log-bytes: %v", corCmd.Args)
	}
}

func TestSafeApplyAutoRollbackAndConfirm(t *testing.T) {
	tmp := t.TempDir()
	pyDir := filepath.Join(tmp, "python")
	if err := os.MkdirAll(pyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	actionsLog := filepath.Join(tmp, "actions.log")
	rollbackFile := filepath.Join(tmp, "rollback.json")
	runtimePath := writeRuntime(t, func(c *runtimeconfig.Runtime) {
		c.Profile = "server-edge"
		c.WatchdogSeconds = 0
		c.Paths.RuntimeDir = tmp
		c.Paths.Runtime = filepath.Join(tmp, "runtime.json")
	})
	// Copy runtime.json to tmp/runtime.json so rollbackPath() points into tmp.
	rtBytes, err := os.ReadFile(runtimePath)
	if err != nil {
		t.Fatal(err)
	}
	targetRuntime := filepath.Join(tmp, "runtime.json")
	if err := os.WriteFile(targetRuntime, rtBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	stubApply := "#!/bin/sh\n" +
		"echo \"$*\" >> " + actionsLog + "\n" +
		"case \" $* \" in\n" +
		"  *\" --validate \"*) echo '{\"ok\":true}'; exit 0 ;;\n" +
		"  *\" --confirm \"*) rm -f " + rollbackFile + "; echo '{\"confirmed\":true}'; exit 0 ;;\n" +
		"  *\" --rollback \"*) rm -f " + rollbackFile + "; echo '{\"status\":\"ok\"}'; exit 0 ;;\n" +
		"  *\" --safe-apply \"*) echo '{}' > " + rollbackFile + "; echo '{\"status\":\"ok\"}'; exit 0 ;;\n" +
		"  *) echo '{\"status\":\"ok\"}'; exit 0 ;;\n" +
		"esac\n"
	if err := os.WriteFile(filepath.Join(pyDir, "apply_rules.py"), []byte(stubApply), 0o755); err != nil {
		t.Fatal(err)
	}

	manager, err := NewWithOptions(Options{
		Config:      "/etc/ravelin/policy.yaml",
		RuntimePath: targetRuntime,
		EnginePath:  "/nonexistent/engine",
		PythonPath:  pyDir,
		PythonBin:   "/bin/sh",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Stop)

	safe := true
	res, err := manager.ReloadWithOptions(&safe, 1)
	if err != nil {
		t.Fatalf("ReloadWithOptions failed: %v", err)
	}
	if !res.PendingConfirmation {
		t.Fatalf("expected PendingConfirmation=true, got %+v", res)
	}

	// Wait for 1s auto-rollback timer to fire.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if rs := manager.ReloadStatus(); !rs.PendingConfirmation && rs.RollbackCount == 1 && rs.LastStatus == "rolled_back" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	rs := manager.ReloadStatus()
	if rs.PendingConfirmation || rs.RollbackCount != 1 || rs.LastStatus != "rolled_back" {
		t.Fatalf("expected auto-rollback to complete, got %+v", rs)
	}

	// Second safe reload followed by ConfirmReload should not roll back.
	res2, err := manager.ReloadWithOptions(&safe, 5)
	if err != nil || !res2.PendingConfirmation {
		t.Fatalf("second ReloadWithOptions failed: res=%+v err=%v", res2, err)
	}
	if _, err := manager.ConfirmReload(); err != nil {
		t.Fatalf("ConfirmReload failed: %v", err)
	}
	rs2 := manager.ReloadStatus()
	if rs2.PendingConfirmation || rs2.RollbackCount != 1 || rs2.LastStatus != "ok" {
		t.Fatalf("expected confirmed state, got %+v", rs2)
	}
}
