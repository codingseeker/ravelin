package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codingseeker/ravelin/internal/firewall"
)

const DefaultAddress = "127.0.0.1:9191"

type State struct {
	Running  bool `json:"running"`
	PID      int  `json:"pid"`
	Restarts int  `json:"restarts"`
	LastExit *int `json:"last_exit"`
}

type ReloadStatus struct {
	LastStatus          string `json:"last_status"`
	LastReloadAt        string `json:"last_reload_at,omitempty"`
	LastError           string `json:"last_error,omitempty"`
	PendingConfirmation bool   `json:"pending_confirmation"`
	ConfirmDeadline     string `json:"confirm_deadline,omitempty"`
	ReloadCount         uint64 `json:"reload_count"`
	ReloadErrors        uint64 `json:"reload_errors"`
	RollbackCount       uint64 `json:"rollback_count"`
	EngineReloadCount   uint64 `json:"engine_reload_count"`
	EngineReloadErrors  uint64 `json:"engine_reload_errors"`
	EngineLastReloadOK  bool   `json:"engine_last_reload_ok"`
	EngineLastReloadErr string `json:"engine_last_reload_error,omitempty"`
}

type DenylistHealth struct {
	ActiveEntries int `json:"active_entries"`
	MaxEntries    int `json:"max_entries"`
}

type CounterSummary struct {
	PacketsInspected uint64 `json:"packets_inspected"`
	AlertsEmitted    uint64 `json:"alerts_emitted"`
	Drops            uint64 `json:"drops"`
	QueueOverruns    uint64 `json:"queue_overruns"`
}

type ForwardingMetrics struct {
	Enabled   bool   `json:"enabled"`
	Forwarded uint64 `json:"forwarded"`
	Dropped   uint64 `json:"dropped"`
	Errors    uint64 `json:"errors"`
}

type Health struct {
	OK               bool              `json:"ok"`
	Profile          string            `json:"profile,omitempty"`
	Fingerprint      string            `json:"fingerprint,omitempty"`
	KernelTable      string            `json:"kernel_table"`
	DefaultDeny      bool              `json:"default_deny"`
	EngineEnabled    bool              `json:"engine_enabled"`
	Engine           State             `json:"engine"`
	HoneypotEnabled  bool              `json:"honeypot_enabled"`
	Honeypot         State             `json:"honeypot"`
	AutoblockEnabled bool              `json:"autoblock_enabled"`
	Autoblock        State             `json:"autoblock"`
	Denylist         DenylistHealth    `json:"denylist"`
	Counters         CounterSummary    `json:"counters"`
	ReloadStatus     ReloadStatus      `json:"reload_status"`
	Forwarding       ForwardingMetrics `json:"forwarding"`
}

type ChildRestarts struct {
	Engine    int `json:"engine"`
	Honeypot  int `json:"honeypot"`
	Autoblock int `json:"autoblock"`
	Total     int `json:"total"`
}

type ReloadMetrics struct {
	Total               uint64 `json:"total"`
	Errors              uint64 `json:"errors"`
	Rollbacks           uint64 `json:"rollbacks"`
	PendingConfirmation bool   `json:"pending_confirmation"`
	LastSuccess         bool   `json:"last_success"`
	EngineReloads       uint64 `json:"engine_reloads"`
	EngineReloadErrors  uint64 `json:"engine_reload_errors"`
}

type Metrics struct {
	PacketsInspected    uint64            `json:"packets_inspected"`
	AlertsEmitted       uint64            `json:"alerts_emitted"`
	Drops               uint64            `json:"drops"`
	QueueOverruns       uint64            `json:"queue_overruns"`
	ActiveDenylistCount int               `json:"active_denylist_count"`
	DenylistMaxEntries  int               `json:"denylist_max_entries"`
	KernelTablePresent  bool              `json:"kernel_table_present"`
	DefaultDeny         bool              `json:"default_deny"`
	ChildRestarts       ChildRestarts     `json:"child_restarts"`
	Reload              ReloadMetrics     `json:"reload"`
	Forwarding          ForwardingMetrics `json:"forwarding"`
}

type ReloadResult struct {
	Output              string `json:"output"`
	PendingConfirmation bool   `json:"pending_confirmation"`
	ConfirmDeadline     string `json:"confirm_deadline,omitempty"`
}

type Supervisor interface {
	EngineState() State
	HoneypotState() State
	CorrelatorState() State
	EngineEnabled() bool
	HoneypotEnabled() bool
	AutoblockEnabled() bool
	Profile() string
	Fingerprint() string
	ReloadStatus() ReloadStatus
	Reload() (string, error)
	ReloadWithOptions(safe *bool, confirmTimeout int) (ReloadResult, error)
	ConfirmReload() (string, error)
	Rollback() (string, error)
	Validate() (string, error)
	RestartHoneypot() error
	NftPath() string
	Metrics() Metrics
}

type Config struct {
	Address        string
	UnixSocket     string
	UnixSocketMode os.FileMode
	AuthToken      string
}

type Server struct {
	listener     net.Listener
	unixListener net.Listener
	unixSocket   string
	supervisor   Supervisor
	address      string
	authToken    string
	closeOnce    sync.Once
}

func New(address string, supervisor Supervisor) (*Server, error) {
	return NewWithConfig(Config{Address: address}, supervisor)
}

func NewWithConfig(cfg Config, supervisor Supervisor) (*Server, error) {
	addr := cfg.Address
	if addr == "" && cfg.UnixSocket == "" {
		addr = DefaultAddress
	}
	if addr == "none" || addr == "off" {
		addr = ""
	}
	var tcpListener net.Listener
	if addr != "" {
		var err error
		tcpListener, err = net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
	}
	var unixListener net.Listener
	if cfg.UnixSocket != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.UnixSocket), 0o755); err != nil {
			if tcpListener != nil {
				_ = tcpListener.Close()
			}
			return nil, err
		}
		if info, err := os.Lstat(cfg.UnixSocket); err == nil {
			if info.Mode()&os.ModeSocket == 0 {
				if tcpListener != nil {
					_ = tcpListener.Close()
				}
				return nil, fmt.Errorf("unix socket path %s exists and is not a socket", cfg.UnixSocket)
			}
			if err := os.Remove(cfg.UnixSocket); err != nil {
				if tcpListener != nil {
					_ = tcpListener.Close()
				}
				return nil, err
			}
		}
		var err error
		unixListener, err = net.Listen("unix", cfg.UnixSocket)
		if err != nil {
			if tcpListener != nil {
				_ = tcpListener.Close()
			}
			return nil, err
		}
		mode := cfg.UnixSocketMode
		if mode == 0 {
			mode = 0o600
		}
		if err := os.Chmod(cfg.UnixSocket, mode); err != nil {
			_ = unixListener.Close()
			_ = os.Remove(cfg.UnixSocket)
			if tcpListener != nil {
				_ = tcpListener.Close()
			}
			return nil, err
		}
	}
	return &Server{
		listener:     tcpListener,
		unixListener: unixListener,
		unixSocket:   cfg.UnixSocket,
		supervisor:   supervisor,
		address:      addr,
		authToken:    cfg.AuthToken,
	}, nil
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/policy/validate", s.handleValidate)
	mux.Handle("/policy/reload", s.authGuard(http.HandlerFunc(s.handleReload)))
	mux.Handle("/policy/confirm", s.authGuard(http.HandlerFunc(s.handleConfirm)))
	mux.Handle("/policy/rollback", s.authGuard(http.HandlerFunc(s.handleRollback)))
	mux.Handle("/rules/reload", s.authGuard(http.HandlerFunc(s.handleReload)))
	mux.Handle("/honeypot/restart", s.authGuard(http.HandlerFunc(s.handleHoneypotRestart)))
	return mux
}

func (s *Server) Serve() error {
	routes := s.routes()
	errCh := make(chan error, 2)
	listeners := 0
	if s.listener != nil {
		listeners++
		srv := &http.Server{
			Handler:           s.hostGuard(routes),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      75 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		go func() {
			errCh <- srv.Serve(s.listener)
		}()
	}
	if s.unixListener != nil {
		listeners++
		srv := &http.Server{
			Handler:           s.unixHostGuard(routes),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      75 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		go func() {
			errCh <- srv.Serve(s.unixListener)
		}()
	}
	if listeners == 0 {
		return errors.New("no listeners configured")
	}
	var firstErr error
	for i := 0; i < listeners; i++ {
		if err := <-errCh; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		if s.listener != nil {
			if closeErr := s.listener.Close(); closeErr != nil {
				err = closeErr
			}
		}
		if s.unixListener != nil {
			if closeErr := s.unixListener.Close(); closeErr != nil && err == nil {
				err = closeErr
			}
		}
		if s.unixSocket != "" {
			_ = os.Remove(s.unixSocket)
		}
	})
	return err
}

func (s *Server) authGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.authToken == "" {
			next.ServeHTTP(w, r)
			return
		}
		header := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"ok":false,"error":"unauthorized"}`))
			return
		}
		provided := header[len(prefix):]
		if subtle.ConstantTimeCompare([]byte(provided), []byte(s.authToken)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"ok":false,"error":"unauthorized"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) unixHostGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		if hostNoPort, _, err := net.SplitHostPort(host); err == nil {
			host = hostNoPort
		}
		switch host {
		case "", "localhost", "127.0.0.1", "::1", "unix":
			next.ServeHTTP(w, r)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"reason":"invalid host"}`))
		}
	})
}

func (s *Server) allowedHosts() map[string]bool {
	host, port, err := net.SplitHostPort(s.address)
	if err != nil {
		return map[string]bool{strings.ToLower(s.address): true}
	}
	allowed := map[string]bool{
		strings.ToLower(net.JoinHostPort(host, port)): true,
	}
	switch host {
	case "127.0.0.1", "::1", "0.0.0.0", "::":
		allowed[strings.ToLower(net.JoinHostPort("localhost", port))] = true
		allowed[strings.ToLower(net.JoinHostPort("127.0.0.1", port))] = true
		allowed[strings.ToLower(net.JoinHostPort("::1", port))] = true
	}
	return allowed
}

func (s *Server) hostGuard(next http.Handler) http.Handler {
	allowed := s.allowedHosts()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowed[strings.ToLower(r.Host)] {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"reason":"invalid host"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func boolToGauge(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	status := firewall.Check(ctx, s.supervisor.NftPath())
	kernelTable := "missing"
	if status.Present {
		kernelTable = "present"
	}
	engine := s.supervisor.EngineState()
	honeypot := s.supervisor.HoneypotState()
	autoblock := s.supervisor.CorrelatorState()
	engineEnabled := s.supervisor.EngineEnabled()
	honeypotEnabled := s.supervisor.HoneypotEnabled()
	autoblockEnabled := s.supervisor.AutoblockEnabled()
	metrics := s.supervisor.Metrics()
	reloadStatus := s.supervisor.ReloadStatus()
	ok := status.Present && status.DefaultDeny &&
		(!engineEnabled || engine.Running) &&
		(!honeypotEnabled || honeypot.Running) &&
		(!autoblockEnabled || autoblock.Running)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(Health{
		OK:               ok,
		Profile:          s.supervisor.Profile(),
		Fingerprint:      s.supervisor.Fingerprint(),
		KernelTable:      kernelTable,
		DefaultDeny:      status.DefaultDeny,
		EngineEnabled:    engineEnabled,
		Engine:           engine,
		HoneypotEnabled:  honeypotEnabled,
		Honeypot:         honeypot,
		AutoblockEnabled: autoblockEnabled,
		Autoblock:        autoblock,
		Denylist: DenylistHealth{
			ActiveEntries: metrics.ActiveDenylistCount,
			MaxEntries:    metrics.DenylistMaxEntries,
		},
		Counters: CounterSummary{
			PacketsInspected: metrics.PacketsInspected,
			AlertsEmitted:    metrics.AlertsEmitted,
			Drops:            metrics.Drops,
			QueueOverruns:    metrics.QueueOverruns,
		},
		ReloadStatus: reloadStatus,
		Forwarding:   metrics.Forwarding,
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	metrics := s.supervisor.Metrics()
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	accept := strings.ToLower(r.Header.Get("Accept"))
	if format == "prometheus" || format == "prom" ||
		(format == "" && strings.Contains(accept, "text/plain") && !strings.Contains(accept, "application/json")) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w,
			"# TYPE ravelin_packets_inspected_total counter\n"+
				"ravelin_packets_inspected_total %d\n"+
				"# TYPE ravelin_alerts_emitted_total counter\n"+
				"ravelin_alerts_emitted_total %d\n"+
				"# TYPE ravelin_packets_dropped_total counter\n"+
				"ravelin_packets_dropped_total %d\n"+
				"# TYPE ravelin_queue_overruns_total counter\n"+
				"ravelin_queue_overruns_total %d\n"+
				"# TYPE ravelin_denylist_active_entries gauge\n"+
				"ravelin_denylist_active_entries %d\n"+
				"# TYPE ravelin_denylist_max_entries gauge\n"+
				"ravelin_denylist_max_entries %d\n"+
				"# TYPE ravelin_kernel_table_present gauge\n"+
				"ravelin_kernel_table_present %d\n"+
				"# TYPE ravelin_default_deny gauge\n"+
				"ravelin_default_deny %d\n"+
				"# TYPE ravelin_child_restarts_total counter\n"+
				"ravelin_child_restarts_total{child=\"engine\"} %d\n"+
				"ravelin_child_restarts_total{child=\"honeypot\"} %d\n"+
				"ravelin_child_restarts_total{child=\"autoblock\"} %d\n"+
				"# TYPE ravelin_policy_reloads_total counter\n"+
				"ravelin_policy_reloads_total %d\n"+
				"# TYPE ravelin_policy_reload_errors_total counter\n"+
				"ravelin_policy_reload_errors_total %d\n"+
				"# TYPE ravelin_policy_rollbacks_total counter\n"+
				"ravelin_policy_rollbacks_total %d\n"+
				"# TYPE ravelin_policy_pending_confirmation gauge\n"+
				"ravelin_policy_pending_confirmation %d\n"+
				"# TYPE ravelin_engine_reloads_total counter\n"+
				"ravelin_engine_reloads_total %d\n"+
				"# TYPE ravelin_engine_reload_errors_total counter\n"+
				"ravelin_engine_reload_errors_total %d\n"+
				"# TYPE ravelin_forwarded_events_total counter\n"+
				"ravelin_forwarded_events_total %d\n"+
				"# TYPE ravelin_forward_dropped_total counter\n"+
				"ravelin_forward_dropped_total %d\n"+
				"# TYPE ravelin_forward_errors_total counter\n"+
				"ravelin_forward_errors_total %d\n",
			metrics.PacketsInspected,
			metrics.AlertsEmitted,
			metrics.Drops,
			metrics.QueueOverruns,
			metrics.ActiveDenylistCount,
			metrics.DenylistMaxEntries,
			boolToGauge(metrics.KernelTablePresent),
			boolToGauge(metrics.DefaultDeny),
			metrics.ChildRestarts.Engine,
			metrics.ChildRestarts.Honeypot,
			metrics.ChildRestarts.Autoblock,
			metrics.Reload.Total,
			metrics.Reload.Errors,
			metrics.Reload.Rollbacks,
			boolToGauge(metrics.Reload.PendingConfirmation),
			metrics.Reload.EngineReloads,
			metrics.Reload.EngineReloadErrors,
			metrics.Forwarding.Forwarded,
			metrics.Forwarding.Dropped,
			metrics.Forwarding.Errors,
		)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(metrics)
}

func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	output, err := s.supervisor.Validate()
	if err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		writeOutput(w, output, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":     true,
		"output": output,
	})
}

func parseSafeQuery(r *http.Request) (*bool, int, error) {
	query := r.URL.Query()
	var safePtr *bool
	if raw := strings.TrimSpace(query.Get("safe")); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, 0, fmt.Errorf("invalid safe parameter: %w", err)
		}
		safePtr = &parsed
	}
	confirmTimeout := 0
	for _, key := range []string{"confirm_timeout", "revert_after"} {
		if raw := strings.TrimSpace(query.Get(key)); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed <= 0 || parsed > 86400 {
				return nil, 0, fmt.Errorf("invalid %s parameter (must be 1..86400)", key)
			}
			confirmTimeout = parsed
			if safePtr == nil {
				enabled := true
				safePtr = &enabled
			}
		}
	}
	return safePtr, confirmTimeout, nil
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	safePtr, confirmTimeout, err := parseSafeQuery(r)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeOutput(w, "", err)
		return
	}
	res, err := s.supervisor.ReloadWithOptions(safePtr, confirmTimeout)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeOutput(w, res.Output, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	payload := map[string]any{
		"ok":                   true,
		"output":               res.Output,
		"pending_confirmation": res.PendingConfirmation,
	}
	if res.ConfirmDeadline != "" {
		payload["confirm_deadline"] = res.ConfirmDeadline
	}
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) handleConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	output, err := s.supervisor.ConfirmReload()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeOutput(w, output, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":     true,
		"output": output,
	})
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	output, err := s.supervisor.Rollback()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeOutput(w, output, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":     true,
		"output": output,
	})
}

func (s *Server) handleHoneypotRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := s.supervisor.RestartHoneypot(); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeOutput(w, "", err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func writeOutput(w http.ResponseWriter, output string, err error) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":     false,
		"error":  err.Error(),
		"output": output,
	})
}
