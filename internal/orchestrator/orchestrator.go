package orchestrator

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/codingseeker/ravelin/internal/api"
	"github.com/fsnotify/fsnotify"
)

const (
	runtimeDir             = "/run/ravelin"
	rulesFile              = "rules.json"
	autoblockFile          = "denylist.json"
	autoblockApplyInterval = 10 * time.Second
)

type policyConfig struct {
	HoneypotEnabled  bool
	HoneypotPorts    []int
	HoneypotLog      string
	AutoblockEnabled bool
	AutoblockTTL     int
	AutoblockMax     int
	AutoblockDryRun  bool
}

type Managed struct {
	mu        sync.Mutex
	name      string
	start     func() (*exec.Cmd, error)
	cmd       *exec.Cmd
	startedAt time.Time
	state     api.State
	stopCh    chan struct{}
	restartCh chan struct{}
	doneCh    chan struct{}
	stopOnce  sync.Once
	cycles    int
}

type Manager struct {
	config      string
	enginePath  string
	pythonPath  string
	policy      policyConfig
	engine      *Managed
	honeypot    *Managed
	autoblock   *Managed
	watcher     *fsnotify.Watcher
	stopCh      chan struct{}
	stopOnce    sync.Once
	autoblockCh chan struct{}
}

func loadPolicy(path string) (policyConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return policyConfig{}, err
	}
	result := policyConfig{
		HoneypotPorts: []int{2222},
		HoneypotLog:   "/var/log/ravelin/honeypot.jsonl",
		AutoblockTTL:  3600,
		AutoblockMax:  10000,
	}
	section := ""
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		indented := len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t')
		if !indented {
			section = key
			continue
		}
		if section == "autoblock" {
			switch key {
			case "enabled":
				result.AutoblockEnabled = value == "true"
			case "ttl_seconds":
				if ttl, err := strconv.Atoi(value); err == nil && ttl > 0 {
					result.AutoblockTTL = ttl
				}
			case "max_entries":
				if maxEntries, err := strconv.Atoi(value); err == nil && maxEntries > 0 {
					result.AutoblockMax = maxEntries
				}
			case "dry_run":
				result.AutoblockDryRun = value == "true"
			}
			continue
		}
		if section != "honeypot" {
			continue
		}
		switch key {
		case "enabled":
			result.HoneypotEnabled = value == "true"
		case "ports":
			if ports := parseIntList(value); len(ports) > 0 {
				result.HoneypotPorts = ports
			}
		case "log_path":
			result.HoneypotLog = strings.Trim(value, "\"'")
		}
	}
	return result, nil
}

func parseIntList(value string) []int {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, "[")
	value = strings.TrimSuffix(value, "]")
	result := []int{}
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		port, err := strconv.Atoi(part)
		if err != nil {
			continue
		}
		result = append(result, port)
	}
	return result
}

func joinPorts(ports []int) string {
	parts := make([]string, 0, len(ports))
	for _, port := range ports {
		parts = append(parts, strconv.Itoa(port))
	}
	return strings.Join(parts, ",")
}

func backoff(cycle int) time.Duration {
	if cycle <= 0 {
		return time.Second
	}
	delay := time.Second << uint(cycle)
	if delay > 30*time.Second {
		return 30 * time.Second
	}
	return delay
}

func newManaged(name string, start func() (*exec.Cmd, error)) *Managed {
	return &Managed{name: name, start: start}
}

func (m *Managed) Start() error {
	m.mu.Lock()
	if m.cmd != nil {
		m.mu.Unlock()
		return nil
	}
	m.stopCh = make(chan struct{})
	m.restartCh = make(chan struct{}, 1)
	m.doneCh = make(chan struct{})
	m.mu.Unlock()
	if err := m.spawn(false); err != nil {
		return err
	}
	go m.loop()
	return nil
}

func (m *Managed) spawn(restart bool) error {
	cmd, err := m.start()
	if err != nil {
		m.mu.Lock()
		m.state.Running = false
		m.state.PID = 0
		if restart {
			m.state.Restarts++
		}
		m.mu.Unlock()
		return err
	}
	if err := cmd.Start(); err != nil {
		m.mu.Lock()
		m.state.Running = false
		m.state.PID = 0
		if restart {
			m.state.Restarts++
		}
		m.mu.Unlock()
		return err
	}
	m.mu.Lock()
	m.cmd = cmd
	m.startedAt = time.Now()
	m.state.Running = true
	m.state.PID = cmd.Process.Pid
	if restart {
		m.state.Restarts++
	}
	m.mu.Unlock()
	return nil
}

func (m *Managed) loop() {
	defer close(m.doneCh)
	for {
		m.mu.Lock()
		cmd := m.cmd
		startedAt := m.startedAt
		m.mu.Unlock()
		if cmd == nil {
			return
		}
		err := cmd.Wait()
		exitCode := 0
		if err != nil {
			if exitError, ok := err.(*exec.ExitError); ok {
				exitCode = exitError.ExitCode()
			} else {
				exitCode = -1
			}
		}
		m.mu.Lock()
		m.cmd = nil
		m.state.Running = false
		m.state.LastExit = &exitCode
		if time.Since(startedAt) >= 60*time.Second {
			m.cycles = 0
		}
		stopping := m.stoppingLocked()
		manual := false
		select {
		case <-m.restartCh:
			manual = true
		default:
		}
		m.mu.Unlock()
		if stopping {
			return
		}
		delay := backoff(m.cycles)
		if manual {
			delay = 0
			m.mu.Lock()
			m.cycles = 0
			m.mu.Unlock()
		} else {
			m.mu.Lock()
			m.cycles++
			m.mu.Unlock()
		}
		select {
		case <-m.stopCh:
			return
		case <-m.restartCh:
		case <-time.After(delay):
		}
		m.mu.Lock()
		stopping = m.stoppingLocked()
		m.mu.Unlock()
		if stopping {
			return
		}
		for {
			if err := m.spawn(true); err == nil {
				break
			}
			m.mu.Lock()
			attempt := m.cycles
			m.cycles++
			m.mu.Unlock()
			select {
			case <-m.stopCh:
				return
			case <-time.After(backoff(attempt)):
			}
		}
	}
}

func (m *Managed) stoppingLocked() bool {
	select {
	case <-m.stopCh:
		return true
	default:
		return false
	}
}

func (m *Managed) Signal(sig os.Signal) error {
	m.mu.Lock()
	cmd := m.cmd
	m.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return fmt.Errorf("%s is not running", m.name)
	}
	return cmd.Process.Signal(sig)
}

func (m *Managed) Restart() error {
	m.mu.Lock()
	cmd := m.cmd
	m.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
	}
	select {
	case m.restartCh <- struct{}{}:
	default:
	}
	go func() {
		time.Sleep(2 * time.Second)
		m.mu.Lock()
		current := m.cmd
		m.mu.Unlock()
		if current == cmd && cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGKILL)
		}
	}()
	return nil
}

func (m *Managed) Stop() {
	m.mu.Lock()
	if m.stopCh == nil {
		m.mu.Unlock()
		return
	}
	m.stopOnce.Do(func() { close(m.stopCh) })
	cmd := m.cmd
	m.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
	}
	select {
	case <-m.doneCh:
	case <-time.After(10 * time.Second):
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-m.doneCh:
		case <-time.After(2 * time.Second):
		}
	}
	m.mu.Lock()
	m.state.Running = false
	m.mu.Unlock()
}

func (m *Managed) State() api.State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

func New(config string, enginePath string, pythonPath string) (*Manager, error) {
	policy, err := loadPolicy(config)
	if err != nil {
		return nil, err
	}
	if policy.AutoblockEnabled {
		script := filepath.Join(pythonPath, "autoblock.py")
		if _, err := os.Stat(script); err != nil {
			return nil, fmt.Errorf(
				"autoblock is enabled but %s is unavailable: %w", script, err)
		}
	}
	manager := &Manager{
		config:      config,
		enginePath:  enginePath,
		pythonPath:  pythonPath,
		policy:      policy,
		stopCh:      make(chan struct{}),
		autoblockCh: make(chan struct{}, 1),
	}
	manager.engine = newManaged("engine", func() (*exec.Cmd, error) {
		cmd := exec.Command(enginePath)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd, nil
	})
	manager.honeypot = newManaged("honeypot", func() (*exec.Cmd, error) {
		args := []string{
			filepath.Join(pythonPath, "honeypot.py"),
			"--ports", joinPorts(policy.HoneypotPorts),
			"--log", policy.HoneypotLog,
		}
		cmd := exec.Command("python3", args...)
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
		return cmd, nil
	})
	manager.autoblock = newManaged("autoblock", func() (*exec.Cmd, error) {
		args := []string{
			filepath.Join(pythonPath, "autoblock.py"),
			"--log", policy.HoneypotLog,
			"--out", filepath.Join(runtimeDir, autoblockFile),
			"--ttl", strconv.Itoa(policy.AutoblockTTL),
			"--max", strconv.Itoa(policy.AutoblockMax),
			"--autoblock-log", "/var/log/ravelin/autoblock.jsonl",
		}
		if policy.AutoblockDryRun {
			args = append(args, "--dry-run")
		}
		cmd := exec.Command("python3", args...)
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
		return cmd, nil
	})
	return manager, nil
}

func (m *Manager) Start() error {
	if err := m.engine.Start(); err != nil {
		return err
	}
	if m.policy.HoneypotEnabled {
		if err := m.honeypot.Start(); err != nil {
			m.engine.Stop()
			return err
		}
	}
	if m.policy.AutoblockEnabled {
		if err := m.autoblock.Start(); err != nil {
			m.engine.Stop()
			if m.policy.HoneypotEnabled {
				m.honeypot.Stop()
			}
			return err
		}
		m.startAutoblockApply()
	}
	if err := m.startWatcher(); err != nil {
		m.Stop()
		return err
	}
	return nil
}

func (m *Manager) startWatcher() error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	if err := watcher.Add(runtimeDir); err != nil {
		_ = watcher.Close()
		return err
	}
	m.watcher = watcher
	go func() {
		for {
			select {
			case event, ok := <-watcher.Events:
				if !ok {
					return
				}
				name := filepath.Base(event.Name)
				if name == autoblockFile {
					if m.policy.AutoblockEnabled &&
						event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) != 0 {
						m.requestAutoblockApply()
					}
					continue
				}
				if name != rulesFile {
					continue
				}
				if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) == 0 {
					continue
				}
				_ = m.engine.Signal(syscall.SIGHUP)
			case _, ok := <-watcher.Errors:
				if !ok {
					return
				}
			case <-m.stopCh:
				return
			}
		}
	}()
	return nil
}

func (m *Manager) requestAutoblockApply() {
	select {
	case m.autoblockCh <- struct{}{}:
	default:
	}
}

func (m *Manager) startAutoblockApply() {
	go func() {
		var last time.Time
		for {
			select {
			case <-m.stopCh:
				return
			case <-m.autoblockCh:
				if wait := autoblockApplyInterval - time.Since(last); wait > 0 {
					select {
					case <-m.stopCh:
						return
					case <-time.After(wait):
					}
				}
				last = time.Now()
				cmd := exec.Command(
					"python3",
					filepath.Join(m.pythonPath, "apply_rules.py"),
					"--policy", m.config,
				)
				cmd.Stdout = os.Stderr
				cmd.Stderr = os.Stderr
				if err := cmd.Run(); err != nil {
					fmt.Fprintf(os.Stderr, "autoblock apply failed: %v\n", err)
				}
			}
		}
	}()
}

func (m *Manager) Stop() {
	m.stopOnce.Do(func() { close(m.stopCh) })
	if m.watcher != nil {
		_ = m.watcher.Close()
	}
	m.engine.Stop()
	if m.policy.HoneypotEnabled {
		m.honeypot.Stop()
	}
	if m.policy.AutoblockEnabled {
		m.autoblock.Stop()
	}
}

func (m *Manager) EngineState() api.State {
	return m.engine.State()
}

func (m *Manager) HoneypotState() api.State {
	if !m.policy.HoneypotEnabled {
		return api.State{}
	}
	return m.honeypot.State()
}

func (m *Manager) AutoblockState() api.State {
	if !m.policy.AutoblockEnabled {
		return api.State{}
	}
	return m.autoblock.State()
}

func (m *Manager) RestartHoneypot() error {
	if !m.policy.HoneypotEnabled {
		return fmt.Errorf("honeypot is disabled")
	}
	return m.honeypot.Restart()
}
