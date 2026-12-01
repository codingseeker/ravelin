package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/codingseeker/ravelin/internal/api"
	"github.com/codingseeker/ravelin/internal/orchestrator"
)

type startupLog struct {
	Event       string `json:"event"`
	Config      string `json:"config"`
	EnginePID   int    `json:"engine_pid"`
	HoneypotPID int    `json:"honeypot_pid"`
}

func main() {
	config := flag.String("config", "/etc/ravelin/policy.yaml", "policy path")
	engine := flag.String("engine", "/opt/ravelin/bin/ravelin-engine", "engine binary")
	python := flag.String("python", "/opt/ravelin/python/", "python modules directory")
	flag.Parse()

	if err := os.MkdirAll("/run/ravelin", 0755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	manager, err := orchestrator.New(*config, *engine, *python)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := manager.Start(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	server, err := api.New(api.ListenAddress, manager, *config, *python)
	if err != nil {
		manager.Stop()
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	go func() {
		_ = server.Serve()
	}()

	line, err := json.Marshal(startupLog{
		Event:       "daemon_start",
		Config:      *config,
		EnginePID:   manager.EngineState().PID,
		HoneypotPID: manager.HoneypotState().PID,
	})
	if err != nil {
		manager.Stop()
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, string(line))

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	<-signals
	_ = server.Close()
	manager.Stop()
	os.Exit(0)
}
