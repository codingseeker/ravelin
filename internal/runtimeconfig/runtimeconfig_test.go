package runtimeconfig

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func validRuntime() Runtime {
	return Runtime{
		Version:    2,
		PolicyPath: "/etc/ravelin/policy.yaml",
		Paths: Paths{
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
		Engine: Engine{
			QueueNum:    100,
			QueueBypass: true,
			MaxQueueLen: 4096,
			RulesPath:   "/run/ravelin/rules.json",
			AlertsPath:  "/var/log/ravelin/alerts.jsonl",
		},
		WatchdogSeconds: 30,
	}
}

func writeDocument(t *testing.T, doc any) string {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "runtime.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadAcceptsValidRuntime(t *testing.T) {
	if _, err := Load(writeDocument(t, validRuntime())); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	doc := map[string]any{}
	raw, _ := json.Marshal(validRuntime())
	_ = json.Unmarshal(raw, &doc)
	doc["surprise"] = true
	if _, err := Load(writeDocument(t, doc)); err == nil {
		t.Fatal("expected an unknown-field error")
	}
}

func TestLoadRejectsRelativePaths(t *testing.T) {
	config := validRuntime()
	config.Paths.Alerts = "relative/alerts.jsonl"
	if _, err := Load(writeDocument(t, config)); err == nil {
		t.Fatal("expected a relative-path error")
	}
}

func TestLoadRejectsNonBypassQueue(t *testing.T) {
	config := validRuntime()
	config.Engine.Enabled = true
	config.Engine.QueueBypass = false
	if _, err := Load(writeDocument(t, config)); err == nil {
		t.Fatal("expected a non-bypass queue error")
	}
}

func TestLoadRejectsNonPositiveAutoblockThresholds(t *testing.T) {
	config := validRuntime()
	config.Autoblock = Autoblock{
		Enabled:            true,
		TTLSeconds:         3600,
		MaxEntries:         10000,
		Sources:            []string{"honeypot", "alerts"},
		MinHits:            0,
		HitWindowSeconds:   60,
		RequireEstablished: true,
		UDPMinHits:         3,
		UDPWindowSeconds:   60,
		DenylistPath:       "/run/ravelin/denylist.json",
		EventLogPath:       "/var/log/ravelin/blocks.jsonl",
	}
	if _, err := Load(writeDocument(t, config)); err == nil {
		t.Fatal("expected min_hits validation error")
	}
	config.Autoblock.MinHits = 1
	config.Autoblock.UDPWindowSeconds = 0
	if _, err := Load(writeDocument(t, config)); err == nil {
		t.Fatal("expected udp_window_seconds validation error")
	}
}
