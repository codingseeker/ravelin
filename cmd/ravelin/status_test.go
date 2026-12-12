package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStatusReadsHealthMetricsAndRenders(t *testing.T) {
	client := &http.Client{Transport: statusRoundTripper(func(r *http.Request) (*http.Response, error) {
		body := `{"ok":true,"kernel_table":"present","default_deny":true,"engine":{"running":true,"pid":42,"restarts":2},"honeypot":{"running":true,"pid":43,"restarts":1}}`
		if r.URL.Path == "/metrics" {
			body = `{"packets_inspected":99,"alerts_emitted":4,"drops":2,"active_denylist_count":1,"child_restarts":{"total":3}}`
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: ioNopCloser{strings.NewReader(body)}, Request: r}, nil
	})}
	v := collectStatus("http://local.test", filepath.Join(t.TempDir(), "missing.json"), client, time.Now())
	if v.Source != "api" || !v.Firewall.DefaultDeny || v.Firewall.Engine.PID != 42 {
		t.Fatalf("unexpected API status: %+v", v)
	}
	if v.Metrics.Packets != 99 || v.Metrics.Drops != 2 {
		t.Fatalf("unexpected API metrics: %+v", v.Metrics)
	}
	var rendered strings.Builder
	renderStatus(&rendered, v, 100, time.Now())
	for _, want := range []string{"Firewall:", "default_deny=true", "inspected=99", "Engine: running pid=42"} {
		if !strings.Contains(rendered.String(), want) {
			t.Errorf("render missing %q: %s", want, rendered.String())
		}
	}
}

type statusRoundTripper func(*http.Request) (*http.Response, error)

func (f statusRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type ioNopCloser struct{ *strings.Reader }

func (ioNopCloser) Close() error { return nil }

func TestStatusOfflineFallsBackToRuntimeAndLogs(t *testing.T) {
	dir := t.TempDir()
	alerts := filepath.Join(dir, "alerts.jsonl")
	honeypot := filepath.Join(dir, "honeypot.jsonl")
	blocks := filepath.Join(dir, "blocks.jsonl")
	denylist := filepath.Join(dir, "denylist.json")
	now := time.Now()
	if err := os.WriteFile(alerts, []byte("{\"ts\":\"2026-12-12T01:02:03Z\",\"event\":\"alert\",\"sid\":71,\"msg\":\"scan hit\",\"src\":\"203.0.113.8\",\"sport\":43210,\"verdict\":\"DROP\"}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(honeypot, []byte("{\"ts\":\"2026-12-12T01:02:04Z\",\"event\":\"connect\",\"src_ip\":\"203.0.113.9\",\"src_port\":50001}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blocks, []byte("{\"ts\":\"2026-12-12T01:02:05Z\",\"event\":\"block\",\"ip\":\"203.0.113.8\",\"reason\":\"sid:71\"}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	doc := statusDenylist{Entries: []statusBlock{{IP: "203.0.113.8", Expires: float64(now.Add(5 * time.Minute).Unix()), Reason: "alerts", SID: 71}, {IP: "203.0.113.10", Expires: float64(now.Add(-time.Minute).Unix()), Reason: "old"}}}
	encoded, _ := json.Marshal(doc)
	if err := os.WriteFile(denylist, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	runtime := filepath.Join(dir, "runtime.json")
	raw, _ := json.Marshal(statusRuntime{Paths: statusPaths{Denylist: denylist, Alerts: alerts, Honeypot: honeypot, Blocks: blocks}})
	if err := os.WriteFile(runtime, raw, 0600); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 25 * time.Millisecond}
	v := collectStatus("http://127.0.0.1:1", runtime, client, now)
	if v.Source != "files" || len(v.Blocks) != 1 || v.Metrics.Alerts != 1 || v.Metrics.Drops != 1 {
		t.Fatalf("offline fallback failed: %+v", v)
	}
	if len(v.RuleHits) != 1 || v.RuleHits[0].SID != 71 || v.RuleHits[0].Count != 1 {
		t.Fatalf("rule hits missing: %+v", v.RuleHits)
	}
	if len(v.Recent) < 2 {
		t.Fatalf("recent events missing from logs: %+v", v.Recent)
	}
	var out strings.Builder
	if code := runStatus([]string{"--api", "http://127.0.0.1:1", "--runtime", runtime, "--json"}, &out, &strings.Builder{}); code != 0 {
		t.Fatalf("status --json exit=%d", code)
	}
	var got statusView
	if err := json.Unmarshal([]byte(out.String()), &got); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if got.Source != "files" || len(got.Blocks) != 1 {
		t.Fatalf("JSON fallback not emitted: %+v", got)
	}
}

func TestStatusLineTruncatesAtRuneBoundary(t *testing.T) {
	if got := truncateStatus("wide: café and more", 10); len([]rune(got)) > 10 {
		t.Fatalf("line too wide: %q", got)
	}
}
