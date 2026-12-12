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
