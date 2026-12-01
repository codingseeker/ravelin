package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const ListenAddress = "127.0.0.1:9191"

type State struct {
	Running  bool `json:"running"`
	PID      int  `json:"pid"`
	Restarts int  `json:"restarts"`
	LastExit *int `json:"last_exit"`
}

type Health struct {
	OK          bool   `json:"ok"`
	KernelTable string `json:"kernel_table"`
	Engine      State  `json:"engine"`
	Honeypot    State  `json:"honeypot"`
	Autoblock   State  `json:"autoblock"`
}

type Supervisor interface {
	EngineState() State
	HoneypotState() State
	AutoblockState() State
	RestartHoneypot() error
}

type Server struct {
	listener   net.Listener
	supervisor Supervisor
	config     string
	python     string
}

func New(address string, supervisor Supervisor, config string, python string) (*Server, error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	return &Server{
		listener:   listener,
		supervisor: supervisor,
		config:     config,
		python:     python,
	}, nil
}

func (s *Server) Serve() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/rules/reload", s.handleReload)
	mux.HandleFunc("/honeypot/restart", s.handleHoneypotRestart)
	server := &http.Server{Handler: s.hostGuard(mux)}
	return server.Serve(s.listener)
}

func (s *Server) Close() error {
	return s.listener.Close()
}

func (s *Server) hostGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != ListenAddress && !strings.EqualFold(r.Host, "localhost:9191") {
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
	kernelTable := "missing"
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "nft", "list", "table", "inet", "ravelin").Run(); err == nil {
		kernelTable = "present"
	}
	engine := s.supervisor.EngineState()
	honeypot := s.supervisor.HoneypotState()
	autoblock := s.supervisor.AutoblockState()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(Health{
		OK:          kernelTable == "present" && engine.Running && honeypot.Running,
		KernelTable: kernelTable,
		Engine:      engine,
		Honeypot:    honeypot,
		Autoblock:   autoblock,
	})
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	cmd := exec.Command("python3", filepath.Join(s.python, "apply_rules.py"), "--policy", s.config)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write(stderr.Bytes())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (s *Server) handleHoneypotRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := s.supervisor.RestartHoneypot(); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(err.Error()))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}
