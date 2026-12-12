package orchestrator

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/codingseeker/ravelin/internal/api"
	"github.com/codingseeker/ravelin/internal/firewall"
	"github.com/codingseeker/ravelin/internal/forwarder"
	"github.com/codingseeker/ravelin/internal/runtimeconfig"
	"github.com/fsnotify/fsnotify"
)

const (
	applyTimeout    = 60 * time.Second
	watchdogTimeout = 45 * time.Second
)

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
	runtimePath string
	enginePath  string
	pythonPath  string
	pythonBin   string
	nftPath     string

	runtime atomic.Pointer[runtimeconfig.Runtime]

	mu         sync.Mutex
	engine     *Managed
	honeypot   *Managed
	correlator *Managed
	forwarder  *forwarder.Forwarder

	watcher       *fsnotify.Watcher
	stopCh        chan struct{}
	stopOnce      sync.Once
	applyMu       sync.Mutex
	reconMu       sync.Mutex
	lastApply     atomic.Int64
	reloadMu      sync.Mutex
	reloadState   api.ReloadStatus
	rollbackTimer *time.Timer
	rollbackGen   uint64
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
	m.stopOnce = sync.Once{}
	m.mu.Unlock()
	if err := m.spawn(false); err != nil {
		m.mu.Lock()
		if m.doneCh != nil {
			close(m.doneCh)
		}
		m.stopCh = nil
		m.restartCh = nil
		m.doneCh = nil
		m.mu.Unlock()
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
	if m.stopCh == nil || m.stoppingLocked() {
		m.mu.Unlock()
		return fmt.Errorf("%s is not running", m.name)
	}
	cmd := m.cmd
	restartCh := m.restartCh
	m.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
	}
	select {
	case restartCh <- struct{}{}:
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

func (m *Manager) snapshot() runtimeconfig.Runtime {
	if value := m.runtime.Load(); value != nil {
		return *value
	}
	return runtimeconfig.Runtime{}
}

func (m *Manager) engineStatsPath() string {
	cfg := m.snapshot()
	if cfg.Paths.RuntimeDir != "" {
		return filepath.Join(cfg.Paths.RuntimeDir, "engine-stats.json")
	}
	if m.runtimePath != "" {
		return filepath.Join(filepath.Dir(m.runtimePath), "engine-stats.json")
	}
	return ""
}

func (m *Manager) engineCommand() (*exec.Cmd, error) {
	cfg := m.snapshot()
	args := []string{
		"--queue", strconv.Itoa(cfg.Engine.QueueNum),
		"--rules", cfg.Engine.RulesPath,
		"--alerts", cfg.Engine.AlertsPath,
		"--max-queue-len", strconv.Itoa(cfg.Engine.MaxQueueLen),
	}
	if cfg.Engine.MaxAlertsBytes > 0 {
		args = append(args, "--max-alerts-bytes", strconv.FormatInt(cfg.Engine.MaxAlertsBytes, 10))
	}
	if statsPath := m.engineStatsPath(); statsPath != "" {
		args = append(args, "--stats", statsPath)
	}
	cmd := exec.Command(m.enginePath, args...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return cmd, nil
}

func (m *Manager) honeypotCommand() (*exec.Cmd, error) {
	cfg := m.snapshot()
	ports := make([]string, 0, len(cfg.Honeypot.Ports))
	for _, port := range cfg.Honeypot.Ports {
		ports = append(ports, strconv.Itoa(port))
	}
	args := []string{
		filepath.Join(m.pythonPath, "honeypot.py"),
		"--bind", cfg.Honeypot.Bind,
		"--ports", joinStrings(ports, ","),
		"--log", cfg.Honeypot.LogPath,
		"--banner", cfg.Honeypot.Banner,
		"--read-timeout-ms", strconv.Itoa(cfg.Honeypot.ReadTimeoutMS),
		"--max-read-bytes", strconv.Itoa(cfg.Honeypot.MaxReadBytes),
		"--rate-limit-count", strconv.Itoa(cfg.Honeypot.RateLimitCount),
		"--rate-limit-window-seconds", strconv.Itoa(cfg.Honeypot.RateLimitWindowSeconds),
	}
	if cfg.Honeypot.BannerProfile != "" {
		args = append(args, "--banner-profile", cfg.Honeypot.BannerProfile)
	}
	if cfg.Honeypot.Role != "" {
		args = append(args, "--role", cfg.Honeypot.Role)
	}
	if cfg.Honeypot.CollisionPolicy != "" {
		args = append(args, "--collision-policy", cfg.Honeypot.CollisionPolicy)
	}
	if cfg.Honeypot.MaxConnections > 0 {
		args = append(args, "--max-connections", strconv.Itoa(cfg.Honeypot.MaxConnections))
	}
	if cfg.Honeypot.MaxLogBytes > 0 {
		args = append(args, "--max-log-bytes", strconv.FormatInt(cfg.Honeypot.MaxLogBytes, 10))
	}
	cmd := exec.Command(m.pythonBin, args...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return cmd, nil
}

func (m *Manager) correlatorCommand() (*exec.Cmd, error) {
	cfg := m.snapshot()
	args := []string{
		filepath.Join(m.pythonPath, "autoblock.py"),
		"--policy", m.config,
		"--nft", m.nftPath,
	}
	if cfg.Paths.Runtime != "" {
		args = append(args, "--runtime", cfg.Paths.Runtime)
	}
	if cfg.Paths.Rules != "" {
		args = append(args, "--rules", cfg.Paths.Rules)
	}
	if cfg.Paths.Denylist != "" {
		args = append(args, "--denylist", cfg.Paths.Denylist)
	}
	if cfg.Paths.Fingerprint != "" {
		args = append(args, "--fingerprint", cfg.Paths.Fingerprint)
	}
	if cfg.Paths.Lock != "" {
		args = append(args, "--lock", cfg.Paths.Lock)
	}
	if cfg.Paths.Honeypot != "" {
		args = append(args, "--honeypot-log", cfg.Paths.Honeypot)
	}
	if cfg.Paths.Alerts != "" {
		args = append(args, "--alerts-log", cfg.Paths.Alerts)
	}
	if cfg.Paths.Blocks != "" {
		args = append(args, "--event-log", cfg.Paths.Blocks)
	}
	if cfg.Autoblock.MinHits > 0 {
		args = append(args, "--min-hits", strconv.Itoa(cfg.Autoblock.MinHits))
	}
	if cfg.Autoblock.HitWindowSeconds > 0 {
		args = append(args, "--hit-window-seconds", strconv.Itoa(cfg.Autoblock.HitWindowSeconds))
	}
	if cfg.Autoblock.UDPMinHits > 0 {
		args = append(args, "--udp-min-hits", strconv.Itoa(cfg.Autoblock.UDPMinHits))
	}
	if cfg.Autoblock.UDPWindowSeconds > 0 {
		args = append(args, "--udp-window-seconds", strconv.Itoa(cfg.Autoblock.UDPWindowSeconds))
	}
	if cfg.Autoblock.MaxEventLogBytes > 0 {
		args = append(args, "--max-event-log-bytes", strconv.FormatInt(cfg.Autoblock.MaxEventLogBytes, 10))
	}
	if cfg.Autoblock.SubnetDampenThreshold > 0 {
		args = append(args, "--subnet-dampen-threshold", strconv.Itoa(cfg.Autoblock.SubnetDampenThreshold))
	}
	if cfg.Autoblock.SubnetWindowSeconds > 0 {
		args = append(args, "--subnet-window-seconds", strconv.Itoa(cfg.Autoblock.SubnetWindowSeconds))
	}
	if cfg.Autoblock.SubnetEscalate {
		args = append(args, "--subnet-escalate")
	}
	if cfg.Autoblock.CooldownSeconds > 0 {
		args = append(args, "--cooldown-seconds", strconv.Itoa(cfg.Autoblock.CooldownSeconds))
	}
	if cfg.Autoblock.RepeatTTLMultiplier > 0 {
		args = append(args, "--repeat-ttl-multiplier", strconv.Itoa(cfg.Autoblock.RepeatTTLMultiplier))
	}
	if cfg.Autoblock.MaxTTLSeconds > 0 {
		args = append(args, "--max-ttl-seconds", strconv.Itoa(cfg.Autoblock.MaxTTLSeconds))
	}
	if cfg.Autoblock.RequireEstablished {
		args = append(args, "--require-established")
	} else {
		args = append(args, "--no-require-established")
	}
	cmd := exec.Command(m.pythonBin, args...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return cmd, nil
}

func joinStrings(values []string, separator string) string {
	result := ""
	for index, value := range values {
		if index > 0 {
			result += separator
		}
		result += value
	}
	return result
}

type Options struct {
	Config      string
	RuntimePath string
	EnginePath  string
	PythonPath  string
	PythonBin   string
	NftPath     string
}

func New(config, runtimePath, enginePath, pythonPath string) (*Manager, error) {
	return NewWithOptions(Options{
		Config:      config,
		RuntimePath: runtimePath,
		EnginePath:  enginePath,
		PythonPath:  pythonPath,
	})
}

func NewWithOptions(opts Options) (*Manager, error) {
	runtime, err := runtimeconfig.Load(opts.RuntimePath)
	if err != nil {
		return nil, err
	}
	pythonBin := opts.PythonBin
	if pythonBin == "" {
		pythonBin = "python3"
	}
	nftPath := opts.NftPath
	if nftPath == "" {
		nftPath = "nft"
	}
	manager := &Manager{
		config:      opts.Config,
		runtimePath: opts.RuntimePath,
		enginePath:  opts.EnginePath,
		pythonPath:  opts.PythonPath,
		pythonBin:   pythonBin,
		nftPath:     nftPath,
		stopCh:      make(chan struct{}),
		reloadState: api.ReloadStatus{
			LastStatus:         "idle",
			EngineLastReloadOK: true,
		},
	}
	manager.runtime.Store(&runtime)
	if runtime.Engine.Enabled {
		if _, err := os.Stat(opts.EnginePath); err != nil {
			return nil, fmt.Errorf("engine is enabled but %s is unavailable: %w", opts.EnginePath, err)
		}
	}
	if runtime.Honeypot.Enabled {
		if _, err := os.Stat(filepath.Join(opts.PythonPath, "honeypot.py")); err != nil {
			return nil, fmt.Errorf("honeypot is enabled but its module is unavailable: %w", err)
		}
	}
	if runtime.Autoblock.Enabled {
		if _, err := os.Stat(filepath.Join(opts.PythonPath, "autoblock.py")); err != nil {
			return nil, fmt.Errorf("autoblock is enabled but its module is unavailable: %w", err)
		}
	}
	manager.engine = newManaged("engine", manager.engineCommand)
	manager.honeypot = newManaged("honeypot", manager.honeypotCommand)
	manager.correlator = newManaged("correlator", manager.correlatorCommand)
	manager.forwarder = forwarder.New(runtime.Forwarding, runtime.Paths)
	return manager, nil
}

func (m *Manager) emitAudit(event string, extra map[string]any) {
	m.mu.Lock()
	fwd := m.forwarder
	m.mu.Unlock()
	if fwd == nil {
		return
	}
	payload := map[string]any{
		"ts":    time.Now().UTC().Format(time.RFC3339),
		"event": event,
	}
	for k, v := range extra {
		payload[k] = v
	}
	if raw, err := json.Marshal(payload); err == nil {
		fwd.Emit("audit", string(raw))
	}
}

func (m *Manager) Start() error {
	cfg := m.snapshot()
	m.mu.Lock()
	fwd := m.forwarder
	m.mu.Unlock()
	if fwd != nil {
		fwd.Start()
	}
	if cfg.Engine.Enabled {
		if err := m.engine.Start(); err != nil {
			return err
		}
	}
	if cfg.Honeypot.Enabled {
		if err := m.honeypot.Start(); err != nil {
			m.engine.Stop()
			return err
		}
	}
	if cfg.Autoblock.Enabled {
		if err := m.correlator.Start(); err != nil {
			m.engine.Stop()
			if cfg.Honeypot.Enabled {
				m.honeypot.Stop()
			}
			return err
		}
	}
	if err := m.startWatcher(); err != nil {
		m.Stop()
		return err
	}
	m.startWatchdog()
	m.resumePendingRollback()
	return nil
}

func (m *Manager) startWatcher() error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	directories := map[string]bool{}
	for _, path := range []string{m.runtimePath, m.snapshot().Paths.Rules} {
		if path == "" {
			continue
		}
		directories[filepath.Dir(path)] = true
	}
	for directory := range directories {
		if err := watcher.Add(directory); err != nil {
			_ = watcher.Close()
			return err
		}
	}
	m.watcher = watcher
	go func() {
		for {
			select {
			case event, ok := <-watcher.Events:
				if !ok {
					return
				}
				if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) == 0 {
					continue
				}
				m.handleEvent(event.Name)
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

func (m *Manager) handleEvent(name string) {
	cfg := m.snapshot()
	clean := filepath.Clean(name)
	if cfg.Paths.Rules != "" && clean == filepath.Clean(cfg.Paths.Rules) {
		m.mu.Lock()
		engine := m.engine
		m.mu.Unlock()
		if engine != nil {
			_ = engine.Signal(syscall.SIGHUP)
		}
		return
	}
	if clean != filepath.Clean(m.runtimePath) {
		return
	}
	if time.Since(time.Unix(0, m.lastApply.Load())) < 2*time.Second {
		return
	}
	if err := m.reconcile(); err != nil {
		fmt.Fprintf(os.Stderr, "runtime reconcile failed: %v\n", err)
	}
}

func (m *Manager) startWatchdog() {
	cfg := m.snapshot()
	interval := time.Duration(cfg.WatchdogSeconds) * time.Second
	if interval <= 0 {
		return
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-m.stopCh:
				return
			case <-ticker.C:
				m.watchdog()
			}
		}
	}()
}

func (m *Manager) watchdog() {
	ctx, cancel := context.WithTimeout(context.Background(), watchdogTimeout)
	defer cancel()
	status := firewall.Check(ctx, m.nftPath)
	if status.Present && status.DefaultDeny {
		return
	}
	reason := "kernel table missing"
	if status.Present {
		reason = "kernel table is not default-deny"
	}
	if status.Error != "" {
		reason = status.Error
	}
	fmt.Fprintf(os.Stderr, "ravelin watchdog: %s; re-applying policy\n", reason)
	if _, err := m.apply(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "ravelin watchdog: apply failed: %v\n", err)
	}
}

func (m *Manager) rollbackPath() string {
	if m.runtimePath != "" {
		return filepath.Join(filepath.Dir(m.runtimePath), "rollback.json")
	}
	cfg := m.snapshot()
	if cfg.Paths.RuntimeDir != "" {
		return filepath.Join(cfg.Paths.RuntimeDir, "rollback.json")
	}
	return "/run/ravelin/rollback.json"
}

func (m *Manager) commandOptions() firewall.CommandOptions {
	return firewall.CommandOptions{
		PythonBin:    m.pythonBin,
		ApplyScript:  filepath.Join(m.pythonPath, "apply_rules.py"),
		PolicyPath:   m.config,
		RuntimePath:  m.runtimePath,
		NftPath:      m.nftPath,
		RollbackFile: m.rollbackPath(),
		Timeout:      applyTimeout,
	}
}

func (m *Manager) apply(ctx context.Context) (string, error) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	return m.applyLocked(ctx, m.commandOptions())
}

func (m *Manager) applyLocked(ctx context.Context, opts firewall.CommandOptions) (string, error) {
	output, err := firewall.Apply(ctx, opts)
	if err != nil {
		return output, err
	}
	m.lastApply.Store(time.Now().UnixNano())
	if err := m.reconcile(); err != nil {
		return output, err
	}
	return output, nil
}

func (m *Manager) Validate() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), applyTimeout)
	defer cancel()
	return firewall.Validate(ctx, m.commandOptions())
}

func (m *Manager) Reload() (string, error) {
	res, err := m.ReloadWithOptions(nil, 0)
	return res.Output, err
}

func (m *Manager) cancelRollbackTimerLocked() {
	if m.rollbackTimer != nil {
		m.rollbackTimer.Stop()
		m.rollbackTimer = nil
	}
}

type rollbackSnapshotMeta struct {
	SavedAt  float64  `json:"saved_at"`
	Deadline *float64 `json:"deadline"`
}

func unixFloatToTime(ts float64) time.Time {
	sec := int64(ts)
	nsec := int64((ts - float64(sec)) * float64(time.Second))
	return time.Unix(sec, nsec).UTC()
}

func (m *Manager) rollbackDeadlineFromDisk() (deadline time.Time, hasDeadline bool, exists bool) {
	raw, err := os.ReadFile(m.rollbackPath())
	if err != nil {
		return time.Time{}, false, false
	}
	var meta rollbackSnapshotMeta
	if jsonErr := json.Unmarshal(raw, &meta); jsonErr == nil {
		if meta.Deadline != nil && *meta.Deadline > 0 {
			return unixFloatToTime(*meta.Deadline), true, true
		}
		if meta.SavedAt > 0 {
			timeoutSec := m.snapshot().Reload.ConfirmTimeoutSeconds
			if timeoutSec > 0 {
				return unixFloatToTime(meta.SavedAt).Add(time.Duration(timeoutSec) * time.Second), true, true
			}
		}
	}
	return time.Time{}, false, true
}

func (m *Manager) resumePendingRollback() {
	deadline, hasDeadline, exists := m.rollbackDeadlineFromDisk()
	if !exists {
		return
	}
	if !hasDeadline {
		m.reloadMu.Lock()
		m.cancelRollbackTimerLocked()
		m.rollbackGen++
		m.reloadState.PendingConfirmation = true
		m.reloadState.ConfirmDeadline = ""
		m.reloadState.LastStatus = "pending_confirmation"
		m.reloadMu.Unlock()
		return
	}
	remaining := time.Until(deadline)
	m.reloadMu.Lock()
	m.cancelRollbackTimerLocked()
	m.rollbackGen++
	gen := m.rollbackGen
	m.reloadState.PendingConfirmation = true
	m.reloadState.ConfirmDeadline = deadline.Format(time.RFC3339)
	m.reloadState.LastStatus = "pending_confirmation"
	if remaining > 0 {
		m.rollbackTimer = time.AfterFunc(remaining, func() {
			m.autoRollbackIfUnconfirmed(gen)
		})
		m.reloadMu.Unlock()
		return
	}
	m.reloadMu.Unlock()
	fmt.Fprintf(os.Stderr, "ravelin safe-apply: pending rollback expired across restart; rolling back\n")
	m.autoRollbackIfUnconfirmed(gen)
}

func (m *Manager) ReloadWithOptions(safe *bool, confirmTimeout int) (api.ReloadResult, error) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), applyTimeout)
	defer cancel()
	opts := m.commandOptions()
	if output, err := firewall.Validate(ctx, opts); err != nil {
		m.reloadMu.Lock()
		m.reloadState.ReloadErrors++
		m.reloadState.LastStatus = "error"
		m.reloadState.LastError = err.Error()
		m.reloadState.LastReloadAt = time.Now().UTC().Format(time.RFC3339)
		m.reloadMu.Unlock()
		return api.ReloadResult{Output: output}, err
	}

	cfg := m.snapshot()
	useSafe := cfg.Reload.SafeApply
	if safe != nil {
		useSafe = *safe
	}
	timeoutSec := cfg.Reload.ConfirmTimeoutSeconds
	if confirmTimeout > 0 {
		timeoutSec = confirmTimeout
	}
	if useSafe && timeoutSec <= 0 {
		timeoutSec = 60
	}

	m.reloadMu.Lock()
	m.cancelRollbackTimerLocked()
	m.rollbackGen++
	m.reloadState.PendingConfirmation = false
	m.reloadState.ConfirmDeadline = ""
	m.reloadMu.Unlock()

	opts.SafeApply = useSafe
	opts.ConfirmTimeout = timeoutSec

	output, err := m.applyLocked(ctx, opts)
	if err != nil {
		m.reloadMu.Lock()
		m.reloadState.ReloadErrors++
		m.reloadState.LastStatus = "error"
		m.reloadState.LastError = err.Error()
		m.reloadState.LastReloadAt = time.Now().UTC().Format(time.RFC3339)
		m.reloadMu.Unlock()
		return api.ReloadResult{Output: output}, err
	}

	pending := false
	deadlineStr := ""
	timerDelay := time.Duration(timeoutSec) * time.Second
	if useSafe {
		if diskDeadline, hasDeadline, exists := m.rollbackDeadlineFromDisk(); exists {
			pending = true
			if hasDeadline {
				deadlineStr = diskDeadline.Format(time.RFC3339)
				if remaining := time.Until(diskDeadline); remaining > 0 {
					timerDelay = remaining
				}
			} else {
				deadline := time.Now().UTC().Add(timerDelay)
				deadlineStr = deadline.Format(time.RFC3339)
			}
		}
	}

	m.reloadMu.Lock()
	m.reloadState.ReloadCount++
	m.reloadState.LastError = ""
	m.reloadState.LastReloadAt = time.Now().UTC().Format(time.RFC3339)
	if pending {
		m.reloadState.LastStatus = "pending_confirmation"
		m.reloadState.PendingConfirmation = true
		m.reloadState.ConfirmDeadline = deadlineStr
		gen := m.rollbackGen
		m.rollbackTimer = time.AfterFunc(timerDelay, func() {
			m.autoRollbackIfUnconfirmed(gen)
		})
	} else {
		m.reloadState.LastStatus = "ok"
		m.reloadState.PendingConfirmation = false
		m.reloadState.ConfirmDeadline = ""
	}
	m.reloadMu.Unlock()
	m.emitAudit("policy_reload", map[string]any{"pending_confirmation": pending})

	return api.ReloadResult{
		Output:              output,
		PendingConfirmation: pending,
		ConfirmDeadline:     deadlineStr,
	}, nil
}

func (m *Manager) autoRollbackIfUnconfirmed(gen uint64) {
	select {
	case <-m.stopCh:
		return
	default:
	}
	m.reloadMu.Lock()
	if m.rollbackGen != gen || !m.reloadState.PendingConfirmation {
		m.reloadMu.Unlock()
		return
	}
	m.reloadMu.Unlock()

	fmt.Fprintf(os.Stderr, "ravelin safe-apply: confirmation timeout expired; rolling back\n")
	if _, err := m.Rollback(); err != nil {
		fmt.Fprintf(os.Stderr, "ravelin safe-apply: auto-rollback failed: %v\n", err)
	}
}

func (m *Manager) ConfirmReload() (string, error) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), applyTimeout)
	defer cancel()
	output, err := firewall.Confirm(ctx, m.commandOptions())
	m.reloadMu.Lock()
	m.cancelRollbackTimerLocked()
	m.rollbackGen++
	m.reloadState.PendingConfirmation = false
	m.reloadState.ConfirmDeadline = ""
	if err != nil {
		m.reloadState.LastStatus = "error"
		m.reloadState.LastError = err.Error()
	} else {
		m.reloadState.LastStatus = "ok"
		m.reloadState.LastError = ""
	}
	m.reloadMu.Unlock()
	if err == nil {
		m.emitAudit("policy_confirm", map[string]any{"status": "ok"})
	}
	return output, err
}

func (m *Manager) Rollback() (string, error) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), applyTimeout)
	defer cancel()

	m.reloadMu.Lock()
	m.cancelRollbackTimerLocked()
	m.rollbackGen++
	m.reloadMu.Unlock()

	output, err := firewall.Rollback(ctx, m.commandOptions())
	if err != nil {
		m.reloadMu.Lock()
		m.reloadState.ReloadErrors++
		m.reloadState.LastStatus = "error"
		m.reloadState.LastError = err.Error()
		m.reloadMu.Unlock()
		return output, err
	}
	m.lastApply.Store(time.Now().UnixNano())
	if recErr := m.reconcile(); recErr != nil {
		m.reloadMu.Lock()
		m.reloadState.ReloadErrors++
		m.reloadState.LastStatus = "error"
		m.reloadState.LastError = recErr.Error()
		m.reloadMu.Unlock()
		return output, recErr
	}
	m.reloadMu.Lock()
	m.reloadState.PendingConfirmation = false
	m.reloadState.ConfirmDeadline = ""
	m.reloadState.LastStatus = "rolled_back"
	m.reloadState.LastError = ""
	m.reloadState.RollbackCount++
	m.reloadMu.Unlock()
	m.emitAudit("policy_rollback", map[string]any{"status": "rolled_back"})
	return output, nil
}

func (m *Manager) reconcile() error {
	m.reconMu.Lock()
	defer m.reconMu.Unlock()
	fresh, err := runtimeconfig.Load(m.runtimePath)
	if err != nil {
		return err
	}
	old := m.snapshot()
	m.runtime.Store(&fresh)

	engineChanged := !reflect.DeepEqual(old.Engine, fresh.Engine)
	honeypotChanged := !reflect.DeepEqual(old.Honeypot, fresh.Honeypot)
	correlatorChanged := !reflect.DeepEqual(old.Autoblock, fresh.Autoblock)
	forwardingChanged := !reflect.DeepEqual(old.Forwarding, fresh.Forwarding) || !reflect.DeepEqual(old.Paths, fresh.Paths)

	m.mu.Lock()
	oldEngine, oldHoneypot, oldCorrelator, oldForwarder := m.engine, m.honeypot, m.correlator, m.forwarder
	if engineChanged {
		m.engine = newManaged("engine", m.engineCommand)
	}
	if honeypotChanged {
		m.honeypot = newManaged("honeypot", m.honeypotCommand)
	}
	if correlatorChanged {
		m.correlator = newManaged("correlator", m.correlatorCommand)
	}
	var newForwarder *forwarder.Forwarder
	if forwardingChanged {
		newForwarder = forwarder.New(fresh.Forwarding, fresh.Paths)
		m.forwarder = newForwarder
	}
	engine, honeypot, correlator := m.engine, m.honeypot, m.correlator
	m.mu.Unlock()

	if forwardingChanged {
		if oldForwarder != nil {
			oldForwarder.Stop()
		}
		if newForwarder != nil {
			newForwarder.Start()
		}
	}

	if engineChanged {
		oldEngine.Stop()
		if fresh.Engine.Enabled {
			if err := engine.Start(); err != nil {
				return err
			}
		} else {
			engine.Stop()
		}
	}
	if honeypotChanged {
		oldHoneypot.Stop()
		if fresh.Honeypot.Enabled {
			if err := honeypot.Start(); err != nil {
				return err
			}
		} else {
			honeypot.Stop()
		}
	}
	if correlatorChanged {
		oldCorrelator.Stop()
		if fresh.Autoblock.Enabled {
			if err := correlator.Start(); err != nil {
				return err
			}
		} else {
			correlator.Stop()
		}
	}
	return nil
}

func (m *Manager) Stop() {
	m.stopOnce.Do(func() { close(m.stopCh) })
	m.reloadMu.Lock()
	m.cancelRollbackTimerLocked()
	m.rollbackGen++
	m.reloadMu.Unlock()
	if m.watcher != nil {
		_ = m.watcher.Close()
	}
	m.mu.Lock()
	engine, honeypot, correlator, fwd := m.engine, m.honeypot, m.correlator, m.forwarder
	m.mu.Unlock()
	if fwd != nil {
		fwd.Stop()
	}
	if engine != nil {
		engine.Stop()
	}
	if honeypot != nil {
		honeypot.Stop()
	}
	if correlator != nil {
		correlator.Stop()
	}
}

func (m *Manager) EngineState() api.State {
	m.mu.Lock()
	engine := m.engine
	m.mu.Unlock()
	if engine == nil {
		return api.State{}
	}
	return engine.State()
}

func (m *Manager) HoneypotState() api.State {
	m.mu.Lock()
	honeypot := m.honeypot
	m.mu.Unlock()
	if honeypot == nil {
		return api.State{}
	}
	return honeypot.State()
}

func (m *Manager) CorrelatorState() api.State {
	m.mu.Lock()
	correlator := m.correlator
	m.mu.Unlock()
	if correlator == nil {
		return api.State{}
	}
	return correlator.State()
}

func (m *Manager) HoneypotEnabled() bool {
	return m.snapshot().Honeypot.Enabled
}

func (m *Manager) AutoblockEnabled() bool {
	return m.snapshot().Autoblock.Enabled
}

func (m *Manager) EngineEnabled() bool {
	return m.snapshot().Engine.Enabled
}

func (m *Manager) NftPath() string {
	return m.nftPath
}

func (m *Manager) Profile() string {
	profile := m.snapshot().Profile
	if profile == "" {
		return "standard"
	}
	return profile
}

func (m *Manager) Fingerprint() string {
	return m.snapshot().Fingerprint
}

func (m *Manager) ReloadReport() runtimeconfig.Runtime {
	return m.snapshot()
}

func (m *Manager) ReloadStatus() api.ReloadStatus {
	m.reloadMu.Lock()
	status := m.reloadState
	m.reloadMu.Unlock()
	if stats, ok := readEngineStats(m.engineStatsPath()); ok {
		status.EngineReloadCount = stats.ReloadCount
		status.EngineReloadErrors = stats.ReloadErrors
		status.EngineLastReloadOK = stats.LastReloadOK
		status.EngineLastReloadErr = stats.LastReloadError
	}
	return status
}

func (m *Manager) RestartHoneypot() error {
	m.mu.Lock()
	honeypot := m.honeypot
	m.mu.Unlock()
	if !m.snapshot().Honeypot.Enabled {
		return fmt.Errorf("honeypot is disabled")
	}
	return honeypot.Restart()
}

type engineStatsDoc struct {
	PacketsInspected uint64 `json:"packets_inspected"`
	AlertsEmitted    uint64 `json:"alerts_emitted"`
	PacketsDropped   uint64 `json:"packets_dropped"`
	QueueOverruns    uint64 `json:"queue_overruns"`
	RulesLoaded      uint64 `json:"rules_loaded"`
	ReloadCount      uint64 `json:"reload_count"`
	ReloadErrors     uint64 `json:"reload_errors"`
	LastReloadOK     bool   `json:"last_reload_ok"`
	LastReloadTS     int64  `json:"last_reload_ts"`
	LastReloadError  string `json:"last_reload_error"`
}

type denylistDoc struct {
	Entries []struct {
		IP      string  `json:"ip"`
		Expires float64 `json:"expires"`
	} `json:"entries"`
	IPs []string `json:"ips"`
}

type alertLine struct {
	Verdict string `json:"verdict"`
}

func readEngineStats(path string) (engineStatsDoc, bool) {
	if path == "" {
		return engineStatsDoc{}, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return engineStatsDoc{}, false
	}
	var doc engineStatsDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return engineStatsDoc{}, false
	}
	return doc, true
}

func countAlertsFile(path string) (alerts uint64, drops uint64) {
	if path == "" {
		return 0, 0
	}
	file, err := os.Open(path)
	if err != nil {
		return 0, 0
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry alertLine
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		alerts++
		if strings.EqualFold(entry.Verdict, "DROP") {
			drops++
		}
	}
	return alerts, drops
}

func countActiveDenylist(path string, now float64) int {
	if path == "" {
		return 0
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	var doc denylistDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return 0
	}
	if len(doc.Entries) > 0 {
		seen := map[string]bool{}
		for _, entry := range doc.Entries {
			if entry.IP == "" || entry.Expires <= now {
				continue
			}
			seen[entry.IP] = true
		}
		return len(seen)
	}
	return len(doc.IPs)
}

func (m *Manager) Metrics() api.Metrics {
	cfg := m.snapshot()
	engineState := m.EngineState()
	honeypotState := m.HoneypotState()
	correlatorState := m.CorrelatorState()

	var packetsInspected, alertsEmitted, drops, queueOverruns uint64
	var engineReloads, engineReloadErrors uint64
	if stats, ok := readEngineStats(m.engineStatsPath()); ok {
		packetsInspected = stats.PacketsInspected
		alertsEmitted = stats.AlertsEmitted
		drops = stats.PacketsDropped
		queueOverruns = stats.QueueOverruns
		engineReloads = stats.ReloadCount
		engineReloadErrors = stats.ReloadErrors
	} else {
		alertsEmitted, drops = countAlertsFile(cfg.Paths.Alerts)
	}

	m.reloadMu.Lock()
	rel := m.reloadState
	m.reloadMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	fwStatus := firewall.Check(ctx, m.nftPath)

	activeDenylist := countActiveDenylist(cfg.Paths.Denylist, float64(time.Now().Unix()))
	var fwdStats forwarder.Stats
	m.mu.Lock()
	fwd := m.forwarder
	m.mu.Unlock()
	if fwd != nil {
		fwdStats = fwd.Stats()
	}
	return api.Metrics{
		PacketsInspected:    packetsInspected,
		AlertsEmitted:       alertsEmitted,
		Drops:               drops,
		QueueOverruns:       queueOverruns,
		ActiveDenylistCount: activeDenylist,
		DenylistMaxEntries:  cfg.Autoblock.MaxEntries,
		KernelTablePresent:  fwStatus.Present,
		DefaultDeny:         fwStatus.DefaultDeny,
		ChildRestarts: api.ChildRestarts{
			Engine:    engineState.Restarts,
			Honeypot:  honeypotState.Restarts,
			Autoblock: correlatorState.Restarts,
			Total:     engineState.Restarts + honeypotState.Restarts + correlatorState.Restarts,
		},
		Reload: api.ReloadMetrics{
			Total:               rel.ReloadCount,
			Errors:              rel.ReloadErrors,
			Rollbacks:           rel.RollbackCount,
			PendingConfirmation: rel.PendingConfirmation,
			LastSuccess:         rel.LastStatus != "error",
			EngineReloads:       engineReloads,
			EngineReloadErrors:  engineReloadErrors,
		},
		Forwarding: api.ForwardingMetrics{
			Enabled:   fwdStats.Enabled,
			Forwarded: fwdStats.Forwarded,
			Dropped:   fwdStats.Dropped,
			Errors:    fwdStats.Errors,
		},
	}
}
