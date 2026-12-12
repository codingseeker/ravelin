package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type stubSupervisor struct {
	engine           State
	honeypot         State
	correlator       State
	engineEnabled    bool
	honeypotEnabled  bool
	autoblockEnabled bool
	validateOut      string
	validateErr      error
	reloadOut        string
	reloadErr        error
	restartErr       error
	nftPath          string
	reloadCalls      int
	restartCalls     int
	metrics          Metrics
}

func (s *stubSupervisor) EngineState() State      { return s.engine }
func (s *stubSupervisor) HoneypotState() State    { return s.honeypot }
func (s *stubSupervisor) CorrelatorState() State  { return s.correlator }
func (s *stubSupervisor) EngineEnabled() bool     { return s.engineEnabled }
func (s *stubSupervisor) HoneypotEnabled() bool   { return s.honeypotEnabled }
func (s *stubSupervisor) AutoblockEnabled() bool  { return s.autoblockEnabled }
func (s *stubSupervisor) NftPath() string         { return s.nftPath }
func (s *stubSupervisor) Metrics() Metrics        { return s.metrics }
func (s *stubSupervisor) Validate() (string, error) {
	return s.validateOut, s.validateErr
}
func (s *stubSupervisor) Reload() (string, error) {
	s.reloadCalls++
	return s.reloadOut, s.reloadErr
}
func (s *stubSupervisor) RestartHoneypot() error {
	s.restartCalls++
	return s.restartErr
}

func writeStubNft(t *testing.T, defaultDeny bool) string {
	t.Helper()
	policy := "drop"
	if !defaultDeny {
		policy = "accept"
	}
	script := "#!/bin/sh\ncat <<'EOF'\n" +
		`{"nftables":[{"chain":{"name":"inspect","policy":"accept"}},` +
		`{"chain":{"name":"input","policy":"` + policy + `"}},` +
		`{"chain":{"name":"forward","policy":"drop"}}]}` +
		"\nEOF\n"
	path := filepath.Join(t.TempDir(), "nft")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestHostGuardRejectsUnknownHost(t *testing.T) {
	srv := &Server{
		address:    DefaultAddress,
		supervisor: &stubSupervisor{},
	}
	handler := srv.hostGuard(http.HandlerFunc(srv.handleHealth))
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Host = "evil.example:9191"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestHealthRequiresDefaultDenyAndEnabledChildrenRunning(t *testing.T) {
	sup := &stubSupervisor{
		engineEnabled:   true,
		engine:          State{Running: true, PID: 101},
		honeypotEnabled: false,
		nftPath:         writeStubNft(t, true),
	}
	srv := &Server{address: DefaultAddress, supervisor: sup}

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Host = DefaultAddress
	rec := httptest.NewRecorder()
	srv.hostGuard(http.HandlerFunc(srv.handleHealth)).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var h Health
	if err := json.Unmarshal(rec.Body.Bytes(), &h); err != nil {
		t.Fatal(err)
	}
	if !h.OK || !h.DefaultDeny || h.KernelTable != "present" {
		t.Fatalf("expected healthy response, got %+v", h)
	}

	sup.engine.Running = false
	rec2 := httptest.NewRecorder()
	srv.hostGuard(http.HandlerFunc(srv.handleHealth)).ServeHTTP(rec2, req)
	var h2 Health
	if err := json.Unmarshal(rec2.Body.Bytes(), &h2); err != nil {
		t.Fatal(err)
	}
	if h2.OK {
		t.Fatalf("expected ok=false when enabled engine stopped, got %+v", h2)
	}

	sup.engine.Running = true
	sup.nftPath = writeStubNft(t, false)
	rec3 := httptest.NewRecorder()
	srv.hostGuard(http.HandlerFunc(srv.handleHealth)).ServeHTTP(rec3, req)
	var h3 Health
	if err := json.Unmarshal(rec3.Body.Bytes(), &h3); err != nil {
		t.Fatal(err)
	}
	if h3.OK || h3.DefaultDeny {
		t.Fatalf("expected ok=false when input policy is accept, got %+v", h3)
	}
}

func TestValidateReloadAndHoneypotRestartEndpoints(t *testing.T) {
	sup := &stubSupervisor{
		validateOut: `{"ok":true}`,
		reloadOut:   `{"status":"ok"}`,
	}
	srv := &Server{address: DefaultAddress, supervisor: sup}
	mux := http.NewServeMux()
	mux.HandleFunc("/policy/validate", srv.handleValidate)
	mux.HandleFunc("/policy/reload", srv.handleReload)
	mux.HandleFunc("/rules/reload", srv.handleReload)
	mux.HandleFunc("/honeypot/restart", srv.handleHoneypotRestart)
	handler := srv.hostGuard(mux)

	for _, path := range []string{"/policy/validate", "/policy/reload", "/rules/reload", "/honeypot/restart"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Host = "localhost:9191"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST %s returned %d: %s", path, rec.Code, rec.Body.String())
		}
	}
	if sup.reloadCalls != 2 || sup.restartCalls != 1 {
		t.Fatalf("unexpected call counts: reload=%d restart=%d", sup.reloadCalls, sup.restartCalls)
	}

	sup.validateErr = errors.New("bad policy")
	reqBad := httptest.NewRequest(http.MethodPost, "/policy/validate", nil)
	reqBad.Host = DefaultAddress
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d", recBad.Code)
	}

	sup.restartErr = errors.New("honeypot is disabled")
	reqRestart := httptest.NewRequest(http.MethodPost, "/honeypot/restart", nil)
	reqRestart.Host = DefaultAddress
	recRestart := httptest.NewRecorder()
	handler.ServeHTTP(recRestart, reqRestart)
	if recRestart.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", recRestart.Code)
	}
	var errBody map[string]any
	if err := json.Unmarshal(recRestart.Body.Bytes(), &errBody); err != nil {
		t.Fatalf("expected JSON error body, got %q: %v", recRestart.Body.String(), err)
	}
	if errBody["ok"] != false {
		t.Fatalf("expected ok=false in error JSON, got %+v", errBody)
	}
}

func TestBearerAuthProtectsMutatingEndpoints(t *testing.T) {
	sup := &stubSupervisor{
		validateOut: `{"ok":true}`,
		reloadOut:   `{"status":"ok"}`,
		nftPath:     writeStubNft(t, true),
	}
	srv := &Server{
		address:    DefaultAddress,
		supervisor: sup,
		authToken:  "secret-token-123",
	}
	handler := srv.hostGuard(srv.routes())

	// Read-only endpoints remain reachable without a bearer token.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/health"},
		{http.MethodPost, "/policy/validate"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Host = DefaultAddress
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s without token expected 200, got %d", tc.method, tc.path, rec.Code)
		}
	}

	// Mutating endpoints reject missing or wrong bearer tokens.
	for _, path := range []string{"/policy/reload", "/rules/reload", "/honeypot/restart"} {
		reqMissing := httptest.NewRequest(http.MethodPost, path, nil)
		reqMissing.Host = DefaultAddress
		recMissing := httptest.NewRecorder()
		handler.ServeHTTP(recMissing, reqMissing)
		if recMissing.Code != http.StatusUnauthorized {
			t.Fatalf("POST %s without token expected 401, got %d", path, recMissing.Code)
		}

		reqWrong := httptest.NewRequest(http.MethodPost, path, nil)
		reqWrong.Host = DefaultAddress
		reqWrong.Header.Set("Authorization", "Bearer wrong")
		recWrong := httptest.NewRecorder()
		handler.ServeHTTP(recWrong, reqWrong)
		if recWrong.Code != http.StatusUnauthorized {
			t.Fatalf("POST %s with wrong token expected 401, got %d", path, recWrong.Code)
		}

		reqOK := httptest.NewRequest(http.MethodPost, path, nil)
		reqOK.Host = DefaultAddress
		reqOK.Header.Set("Authorization", "Bearer secret-token-123")
		recOK := httptest.NewRecorder()
		handler.ServeHTTP(recOK, reqOK)
		if recOK.Code != http.StatusOK {
			t.Fatalf("POST %s with valid token expected 200, got %d: %s", path, recOK.Code, recOK.Body.String())
		}
	}
}

func TestUnixDomainSocketControlsPermissionsAndServesRequests(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "control.sock")
	sup := &stubSupervisor{
		reloadOut: `{"status":"ok"}`,
		nftPath:   writeStubNft(t, true),
	}
	srv, err := NewWithConfig(Config{
		Address:    "none",
		UnixSocket: sockPath,
		AuthToken:  "unix-token",
	}, sup)
	if err != nil {
		t.Fatalf("NewWithConfig failed: %v", err)
	}
	go func() {
		_ = srv.Serve()
	}()
	t.Cleanup(func() {
		_ = srv.Close()
	})

	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat unix socket: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on unix socket, got %o", info.Mode().Perm())
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}

	resp, err := client.Get("http://localhost/health")
	if err != nil {
		t.Fatalf("GET /health over unix socket failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on unix /health, got %d", resp.StatusCode)
	}

	reqUnauth, _ := http.NewRequest(http.MethodPost, "http://localhost/policy/reload", nil)
	respUnauth, err := client.Do(reqUnauth)
	if err != nil {
		t.Fatalf("POST /policy/reload over unix socket failed: %v", err)
	}
	_ = respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", respUnauth.StatusCode)
	}

	reqAuth, _ := http.NewRequest(http.MethodPost, "http://localhost/policy/reload", nil)
	reqAuth.Header.Set("Authorization", "Bearer unix-token")
	respAuth, err := client.Do(reqAuth)
	if err != nil {
		t.Fatalf("POST /policy/reload with token failed: %v", err)
	}
	body, _ := io.ReadAll(respAuth.Body)
	_ = respAuth.Body.Close()
	if respAuth.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with token, got %d: %s", respAuth.StatusCode, string(body))
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected unix socket to be removed on Close, got err=%v", err)
	}
}

func TestMetricsEndpointJSONAndPrometheus(t *testing.T) {
	sup := &stubSupervisor{
		metrics: Metrics{
			PacketsInspected:    420,
			AlertsEmitted:       15,
			Drops:               7,
			ActiveDenylistCount: 3,
			ChildRestarts: ChildRestarts{
				Engine:    1,
				Honeypot:  2,
				Autoblock: 0,
				Total:     3,
			},
		},
	}
	srv := &Server{address: DefaultAddress, supervisor: sup}
	handler := srv.hostGuard(srv.routes())

	reqJSON := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqJSON.Host = DefaultAddress
	recJSON := httptest.NewRecorder()
	handler.ServeHTTP(recJSON, reqJSON)
	if recJSON.Code != http.StatusOK {
		t.Fatalf("GET /metrics expected 200, got %d", recJSON.Code)
	}
	var got Metrics
	if err := json.Unmarshal(recJSON.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode metrics JSON: %v", err)
	}
	if got.PacketsInspected != 420 || got.AlertsEmitted != 15 || got.Drops != 7 ||
		got.ActiveDenylistCount != 3 || got.ChildRestarts.Total != 3 {
		t.Fatalf("unexpected metrics payload: %+v", got)
	}

	reqProm := httptest.NewRequest(http.MethodGet, "/metrics?format=prometheus", nil)
	reqProm.Host = DefaultAddress
	recProm := httptest.NewRecorder()
	handler.ServeHTTP(recProm, reqProm)
	if recProm.Code != http.StatusOK {
		t.Fatalf("GET /metrics?format=prometheus expected 200, got %d", recProm.Code)
	}
	body := recProm.Body.String()
	for _, want := range []string{
		"ravelin_packets_inspected_total 420",
		"ravelin_alerts_emitted_total 15",
		"ravelin_packets_dropped_total 7",
		"ravelin_denylist_active_entries 3",
		`ravelin_child_restarts_total{child="honeypot"} 2`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("prometheus output missing %q:\n%s", want, body)
		}
	}

	reqMethod := httptest.NewRequest(http.MethodPost, "/metrics", nil)
	reqMethod.Host = DefaultAddress
	recMethod := httptest.NewRecorder()
	handler.ServeHTTP(recMethod, reqMethod)
	if recMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /metrics expected 405, got %d", recMethod.Code)
	}
}
