package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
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
}

type Server struct {
	listener   net.Listener
	supervisor Supervisor
	address    string
}

func New(address string, supervisor Supervisor) (*Server, error) {
	if address == "" {
		address = DefaultAddress
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	return &Server{
		listener:   listener,
		supervisor: supervisor,
		address:    address,
	}, nil
}

func (s *Server) Serve() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/policy/validate", s.handleValidate)
	mux.HandleFunc("/policy/reload", s.handleReload)
	mux.HandleFunc("/rules/reload", s.handleReload)
	mux.HandleFunc("/honeypot/restart", s.handleHoneypotRestart)
	server := &http.Server{Handler: s.hostGuard(mux)}
	return server.Serve(s.listener)
}

func (s *Server) Close() error {
	return s.listener.Close()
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
