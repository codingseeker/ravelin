package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/codingseeker/ravelin/internal/api"
	"github.com/codingseeker/ravelin/internal/firewall"
	"github.com/codingseeker/ravelin/internal/orchestrator"
)

type startupLog struct {
	Event        string `json:"event"`
	Config       string `json:"config"`
	Runtime      string `json:"runtime"`
	EnginePID    int    `json:"engine_pid"`
	HoneypotPID  int    `json:"honeypot_pid"`
	AutoblockPID int    `json:"autoblock_pid"`
}

func resolveAuthToken(flagToken, tokenFile string) (string, error) {
	if flagToken != "" && tokenFile != "" {
		return "", fmt.Errorf("use only one of --auth-token or --auth-token-file")
	}
	if tokenFile != "" {
		data, err := os.ReadFile(tokenFile)
		if err != nil {
			return "", fmt.Errorf("cannot read auth token file %s: %w", tokenFile, err)
		}
		token := strings.TrimSpace(string(data))
		if token == "" {
			return "", fmt.Errorf("auth token file %s is empty", tokenFile)
		}
		return token, nil
	}
	if flagToken != "" {
		return flagToken, nil
	}
	return strings.TrimSpace(os.Getenv("RAVELIN_API_TOKEN")), nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "status" {
		os.Exit(runStatus(os.Args[2:], os.Stdout, os.Stderr))
	}
	config := flag.String("config", "/etc/ravelin/policy.yaml", "policy path")
	runtimePath := flag.String("runtime", "/run/ravelin/runtime.json", "compiled runtime config")
	engine := flag.String("engine", "/opt/ravelin/bin/ravelin-engine", "engine binary")
	python := flag.String("python", "/opt/ravelin/python/", "python modules directory")
	pythonBin := flag.String("python-bin", "python3", "python interpreter")
	nftBin := flag.String("nft", "nft", "nftables CLI binary")
	listen := flag.String("listen", api.DefaultAddress, "API listen address (or \"none\" to disable TCP)")
	unixSocket := flag.String("unix-socket", "", "optional Unix domain socket path for API control")
	authToken := flag.String("auth-token", "", "optional bearer token for mutating API endpoints")
	authTokenFile := flag.String("auth-token-file", "", "optional file containing bearer token for mutating API endpoints")
	flag.Parse()

	token, err := resolveAuthToken(*authToken, *authTokenFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	if err := os.MkdirAll(filepath.Dir(*runtimePath), 0755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	applyCtx, cancelApply := context.WithTimeout(context.Background(), 60*time.Second)
	output, applyErr := firewall.Apply(applyCtx, firewall.CommandOptions{
		PythonBin:   *pythonBin,
		ApplyScript: filepath.Join(*python, "apply_rules.py"),
		PolicyPath:  *config,
		RuntimePath: *runtimePath,
		NftPath:     *nftBin,
		Timeout:     60 * time.Second,
	})
	cancelApply()
	if applyErr != nil {
		fmt.Fprintf(os.Stderr, "startup apply failed: %v\n%s\n", applyErr, output)
		if _, statErr := os.Stat(*runtimePath); statErr != nil {
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "continuing with the last validated runtime configuration")
	}

	manager, err := orchestrator.NewWithOptions(orchestrator.Options{
		Config:      *config,
		RuntimePath: *runtimePath,
		EnginePath:  *engine,
		PythonPath:  *python,
		PythonBin:   *pythonBin,
		NftPath:     *nftBin,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := manager.Start(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	server, err := api.NewWithConfig(api.Config{
		Address:        *listen,
		UnixSocket:     *unixSocket,
		UnixSocketMode: 0o600,
		AuthToken:      token,
	}, manager)
	if err != nil {
		manager.Stop()
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	go func() {
		_ = server.Serve()
	}()

	line, err := json.Marshal(startupLog{
		Event:        "daemon_start",
		Config:       *config,
		Runtime:      *runtimePath,
		EnginePID:    manager.EngineState().PID,
		HoneypotPID:  manager.HoneypotState().PID,
		AutoblockPID: manager.CorrelatorState().PID,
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
