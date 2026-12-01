package orchestrator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePolicy(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCanonicalAutoblockFile(t *testing.T) {
	if autoblockFile != "denylist.json" {
		t.Errorf("unexpected denylist filename: %s", autoblockFile)
	}
	if got := filepath.Join(runtimeDir, autoblockFile); got != "/run/ravelin/denylist.json" {
		t.Errorf("unexpected denylist path: %s", got)
	}
}

func TestLoadPolicyAutoblockDefaults(t *testing.T) {
	policy, err := loadPolicy(writePolicy(t, "version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if policy.AutoblockEnabled {
		t.Error("autoblock must be disabled by default")
	}
	if policy.AutoblockTTL != 3600 || policy.AutoblockMax != 10000 {
		t.Errorf("unexpected autoblock defaults: ttl=%d max=%d",
			policy.AutoblockTTL, policy.AutoblockMax)
	}
}

func TestNewRejectsMissingAutoblockScript(t *testing.T) {
	config := writePolicy(t, "version: 1\nautoblock:\n  enabled: true\n")
	_, err := New(config, "/nonexistent/engine", t.TempDir())
	if err == nil {
		t.Fatal("expected an error when the autoblock worker is missing")
	}
	if !strings.Contains(err.Error(), "autoblock.py") {
		t.Errorf("error should name the missing worker: %v", err)
	}
}

func TestNewAcceptsPresentAutoblockScript(t *testing.T) {
	pythonDir := t.TempDir()
	script := filepath.Join(pythonDir, "autoblock.py")
	if err := os.WriteFile(script, []byte("#!/usr/bin/env python3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config := writePolicy(t, "version: 1\nautoblock:\n  enabled: true\n")
	manager, err := New(config, "/nonexistent/engine", pythonDir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !manager.policy.AutoblockEnabled {
		t.Error("autoblock should be enabled in the parsed policy")
	}
}
