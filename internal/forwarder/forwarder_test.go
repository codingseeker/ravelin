package forwarder

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codingseeker/ravelin/internal/runtimeconfig"
)

func TestForwarderJournaldSyslogAndWebhook(t *testing.T) {
	tmp := t.TempDir()
	journalSock := filepath.Join(tmp, "journal.sock")
	syslogSock := filepath.Join(tmp, "devlog.sock")
	alertsLog := filepath.Join(tmp, "alerts.jsonl")
	if err := os.WriteFile(alertsLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	jConn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: journalSock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = jConn.Close() })

	sConn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: syslogSock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sConn.Close() })

	webhookCh := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hook-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		data, _ := io.ReadAll(r.Body)
		webhookCh <- string(data)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	f := New(runtimeconfig.ForwardingConfig{
		Enabled:   true,
		Sources:   []string{"alerts"},
		QueueSize: 16,
		Journald:  runtimeconfig.JournaldForwardConfig{Enabled: true, Socket: journalSock},
		Syslog:    runtimeconfig.SyslogForwardConfig{Enabled: true, Address: syslogSock, Tag: "ravelin"},
		Webhook: runtimeconfig.WebhookForwardConfig{
			Enabled:     true,
			URL:         srv.URL,
			TimeoutMS:   1000,
			BearerToken: "hook-secret",
		},
	}, runtimeconfig.Paths{Alerts: alertsLog})

	f.Start()
	t.Cleanup(f.Stop)

	// Append an alert line after Start() and verify all 3 sinks receive it.
	if err := os.WriteFile(alertsLog, []byte(`{"event":"alert","sid":1001}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	jBuf := make([]byte, 2048)
	_ = jConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	jn, err := jConn.Read(jBuf)
	if err != nil {
		t.Fatalf("journald read failed: %v", err)
	}
	if !strings.Contains(string(jBuf[:jn]), "SYSLOG_IDENTIFIER=ravelin") || !strings.Contains(string(jBuf[:jn]), `"sid":1001`) {
		t.Fatalf("unexpected journald payload: %q", string(jBuf[:jn]))
	}

	sBuf := make([]byte, 2048)
	_ = sConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	sn, err := sConn.Read(sBuf)
	if err != nil {
		t.Fatalf("syslog read failed: %v", err)
	}
	if !strings.Contains(string(sBuf[:sn]), "ravelin[alerts]:") {
		t.Fatalf("unexpected syslog payload: %q", string(sBuf[:sn]))
	}

	select {
	case got := <-webhookCh:
		var parsed map[string]any
		if err := json.Unmarshal([]byte(got), &parsed); err != nil {
			t.Fatalf("invalid webhook json: %v", err)
		}
		if parsed["source"] != "alerts" {
			t.Fatalf("unexpected webhook source: %+v", parsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for webhook payload")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if f.Stats().Forwarded >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	stats := f.Stats()
	if stats.Forwarded < 3 || stats.Errors != 0 {
		t.Fatalf("unexpected forwarder stats: %+v", stats)
	}
}

func TestForwarderIsNonBlockingWhenQueueFull(t *testing.T) {
	gate := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-gate:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(func() {
		close(gate)
		srv.Close()
	})

	f := New(runtimeconfig.ForwardingConfig{
		Enabled:   true,
		QueueSize: 2,
		Webhook:   runtimeconfig.WebhookForwardConfig{Enabled: true, URL: srv.URL, TimeoutMS: 500},
	}, runtimeconfig.Paths{})
	f.Start()
	t.Cleanup(f.Stop)

	start := time.Now()
	for i := 0; i < 25; i++ {
		f.Emit("audit", `{"event":"reload"}`)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("Emit blocked for %s", time.Since(start))
	}
	if f.Stats().Dropped == 0 {
		t.Fatal("expected excess events to drop when queue is full")
	}
}

func TestForwarderStopAbortsSlowWebhookImmediately(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(func() {
		close(release)
		srv.Close()
	})

	f := New(runtimeconfig.ForwardingConfig{
		Enabled:   true,
		QueueSize: 8,
		Webhook:   runtimeconfig.WebhookForwardConfig{Enabled: true, URL: srv.URL, TimeoutMS: 5000},
	}, runtimeconfig.Paths{})
	f.Start()
	f.Emit("audit", `{"event":"slow"}`)

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("webhook request never started")
	}

	stopStart := time.Now()
	f.Stop()
	if elapsed := time.Since(stopStart); elapsed > 500*time.Millisecond {
		t.Fatalf("Stop() blocked %s waiting for hung webhook", elapsed)
	}
}
