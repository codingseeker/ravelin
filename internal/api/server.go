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

type Health struct {
	OK               bool   `json:"ok"`
	KernelTable      string `json:"kernel_table"`
	DefaultDeny      bool   `json:"default_deny"`
	EngineEnabled    bool   `json:"engine_enabled"`
	Engine           State  `json:"engine"`
	HoneypotEnabled  bool   `json:"honeypot_enabled"`
	Honeypot         State  `json:"honeypot"`
	AutoblockEnabled bool   `json:"autoblock_enabled"`
	Autoblock        State  `json:"autoblock"`
}

type ChildRestarts struct {
	Engine    int `json:"engine"`
	Honeypot  int `json:"honeypot"`
	Autoblock int `json:"autoblock"`
	Total     int `json:"total"`
}

type Metrics struct {
	PacketsInspected    uint64        `json:"packets_inspected"`
	AlertsEmitted       uint64        `json:"alerts_emitted"`
	Drops               uint64        `json:"drops"`
	ActiveDenylistCount int           `json:"active_denylist_count"`
	ChildRestarts       ChildRestarts `json:"child_restarts"`
}

type Supervisor interface {
	EngineState() State
	HoneypotState() State
	CorrelatorState() State
	EngineEnabled() bool
	HoneypotEnabled() bool
	AutoblockEnabled() bool
	Reload() (string, error)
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
		srv := &http.Server{Handler: s.hostGuard(routes)}
		go func() {
			errCh <- srv.Serve(s.listener)
		}()
	}
	if s.unixListener != nil {
		listeners++
		srv := &http.Server{Handler: s.unixHostGuard(routes)}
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
	ok := status.Present && status.DefaultDeny &&
		(!engineEnabled || engine.Running) &&
		(!honeypotEnabled || honeypot.Running) &&
		(!autoblockEnabled || autoblock.Running)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(Health{
		OK:               ok,
		KernelTable:      kernelTable,
		DefaultDeny:      status.DefaultDeny,
		EngineEnabled:    engineEnabled,
		Engine:           engine,
		HoneypotEnabled:  honeypotEnabled,
		Honeypot:         honeypot,
		AutoblockEnabled: autoblockEnabled,
		Autoblock:        autoblock,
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
				"# TYPE ravelin_denylist_active_entries gauge\n"+
				"ravelin_denylist_active_entries %d\n"+
				"# TYPE ravelin_child_restarts_total counter\n"+
				"ravelin_child_restarts_total{child=\"engine\"} %d\n"+
				"ravelin_child_restarts_total{child=\"honeypot\"} %d\n"+
				"ravelin_child_restarts_total{child=\"autoblock\"} %d\n",
			metrics.PacketsInspected,
			metrics.AlertsEmitted,
			metrics.Drops,
			metrics.ActiveDenylistCount,
			metrics.ChildRestarts.Engine,
			metrics.ChildRestarts.Honeypot,
			metrics.ChildRestarts.Autoblock,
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

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	output, err := s.supervisor.Reload()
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
