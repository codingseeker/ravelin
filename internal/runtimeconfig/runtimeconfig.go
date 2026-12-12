package runtimeconfig

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type Paths struct {
	RuntimeDir  string `json:"runtime_dir"`
	Rules       string `json:"rules"`
	Runtime     string `json:"runtime"`
	Denylist    string `json:"denylist"`
	Fingerprint string `json:"fingerprint"`
	Lock        string `json:"lock"`
	Alerts      string `json:"alerts"`
	Honeypot    string `json:"honeypot"`
	Blocks      string `json:"blocks"`
}

type Engine struct {
	Enabled        bool   `json:"enabled"`
	QueueNum       int    `json:"queue_num"`
	QueueBypass    bool   `json:"queue_bypass"`
	MaxQueueLen    int    `json:"max_queue_len"`
	MaxAlertsBytes int64  `json:"max_alerts_bytes"`
	RulesPath      string `json:"rules_path"`
	AlertsPath     string `json:"alerts_path"`
}

type Honeypot struct {
	Enabled                bool   `json:"enabled"`
	Bind                   string `json:"bind"`
	Ports                  []int  `json:"ports"`
	Banner                 string `json:"banner"`
	BannerProfile          string `json:"banner_profile"`
	ReadTimeoutMS          int    `json:"read_timeout_ms"`
	MaxReadBytes           int    `json:"max_read_bytes"`
	RateLimitCount         int    `json:"rate_limit_count"`
	RateLimitWindowSeconds int    `json:"rate_limit_window_seconds"`
	OpenFirewall           bool   `json:"open_firewall"`
	Role                   string `json:"role"`
	CollisionPolicy        string `json:"collision_policy"`
	MaxConnections         int    `json:"max_connections"`
	MaxLogBytes            int64  `json:"max_log_bytes"`
	LogPath                string `json:"log_path"`
}

type Autoblock struct {
	Enabled               bool     `json:"enabled"`
	TTLSeconds            int      `json:"ttl_seconds"`
	MaxEntries            int      `json:"max_entries"`
	DryRun                bool     `json:"dry_run"`
	Allowlist             []string `json:"allowlist"`
	Sources               []string `json:"sources"`
	BlockOnHoneypotTag    bool     `json:"block_on_honeypot_tag"`
	MinHits               int      `json:"min_hits"`
	HitWindowSeconds      int      `json:"hit_window_seconds"`
	RequireEstablished    bool     `json:"require_established"`
	UDPMinHits            int      `json:"udp_min_hits"`
	UDPWindowSeconds      int      `json:"udp_window_seconds"`
	MaxEventLogBytes      int64    `json:"max_event_log_bytes"`
	SubnetDampenThreshold int      `json:"subnet_dampen_threshold"`
	SubnetWindowSeconds   int      `json:"subnet_window_seconds"`
	SubnetEscalate        bool     `json:"subnet_escalate"`
	CooldownSeconds       int      `json:"cooldown_seconds"`
	RepeatTTLMultiplier   int      `json:"repeat_ttl_multiplier"`
	MaxTTLSeconds         int      `json:"max_ttl_seconds"`
	DenylistPath          string   `json:"denylist_path"`
	EventLogPath          string   `json:"event_log_path"`
}

type ProtectedPorts struct {
	TCP []int `json:"tcp"`
	UDP []int `json:"udp"`
}

type ReloadConfig struct {
	SafeApply             bool `json:"safe_apply"`
	ConfirmTimeoutSeconds int  `json:"confirm_timeout_seconds"`
	PreserveActiveSSH     bool `json:"preserve_active_ssh"`
}

type JournaldForwardConfig struct {
	Enabled bool   `json:"enabled"`
	Socket  string `json:"socket"`
}

type SyslogForwardConfig struct {
	Enabled bool   `json:"enabled"`
	Address string `json:"address"`
	Tag     string `json:"tag"`
}

type WebhookForwardConfig struct {
	Enabled     bool   `json:"enabled"`
	URL         string `json:"url"`
	TimeoutMS   int    `json:"timeout_ms"`
	BearerToken string `json:"bearer_token"`
}

type ForwardingConfig struct {
	Enabled   bool                  `json:"enabled"`
	Sources   []string              `json:"sources"`
	QueueSize int                   `json:"queue_size"`
	Journald  JournaldForwardConfig `json:"journald"`
	Syslog    SyslogForwardConfig   `json:"syslog"`
	Webhook   WebhookForwardConfig  `json:"webhook"`
}

type Runtime struct {
	Version         int              `json:"version"`
	Profile         string           `json:"profile"`
	PolicyPath      string           `json:"policy_path"`
	Paths           Paths            `json:"paths"`
	AdminAllowCIDRs []string         `json:"admin_allow_cidrs"`
	ProtectedPorts  ProtectedPorts   `json:"protected_ports"`
	Reload          ReloadConfig     `json:"reload"`
	Forwarding      ForwardingConfig `json:"forwarding"`
	Engine          Engine           `json:"engine"`
	Honeypot        Honeypot         `json:"honeypot"`
	Autoblock       Autoblock        `json:"autoblock"`
	WatchdogSeconds int              `json:"watchdog_seconds"`
	RuleCount       int              `json:"rule_count"`
	Fingerprint     string           `json:"fingerprint"`
}

func Load(path string) (Runtime, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Runtime{}, err
	}
	var result Runtime
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return Runtime{}, fmt.Errorf("invalid runtime config %s: %w", path, err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return Runtime{}, fmt.Errorf("invalid runtime config %s: trailing data", path)
	}
	if err := result.Validate(); err != nil {
		return Runtime{}, err
	}
	return result, nil
}

func (r Runtime) Validate() error {
	if r.Version != 2 {
		return fmt.Errorf("runtime version must be 2, got %d", r.Version)
	}
	if r.PolicyPath == "" {
		return fmt.Errorf("runtime policy_path must not be empty")
	}
	paths := map[string]string{
		"runtime_dir": r.Paths.RuntimeDir,
		"rules":       r.Paths.Rules,
		"runtime":     r.Paths.Runtime,
		"denylist":    r.Paths.Denylist,
		"fingerprint": r.Paths.Fingerprint,
		"lock":        r.Paths.Lock,
		"alerts":      r.Paths.Alerts,
		"honeypot":    r.Paths.Honeypot,
		"blocks":      r.Paths.Blocks,
	}
	for name, value := range paths {
		if value == "" {
			return fmt.Errorf("runtime paths.%s must not be empty", name)
		}
		if !filepath.IsAbs(value) {
			return fmt.Errorf("runtime paths.%s must be absolute", name)
		}
	}
	if r.Engine.QueueNum < 0 || r.Engine.QueueNum > 65535 {
		return fmt.Errorf("runtime engine.queue_num is out of range")
	}
	if r.Engine.MaxQueueLen <= 0 {
		return fmt.Errorf("runtime engine.max_queue_len must be positive")
	}
	if r.Engine.Enabled && !r.Engine.QueueBypass {
		return fmt.Errorf("runtime engine.queue_bypass must be true when enabled")
	}
	if r.Engine.RulesPath == "" || r.Engine.AlertsPath == "" {
		return fmt.Errorf("runtime engine rules_path and alerts_path are required")
	}
	if r.Honeypot.Enabled {
		if len(r.Honeypot.Ports) == 0 {
			return fmt.Errorf("runtime honeypot.ports must not be empty")
		}
		for _, port := range r.Honeypot.Ports {
			if port < 1 || port > 65535 {
				return fmt.Errorf("runtime honeypot port %d is out of range", port)
			}
		}
		if r.Honeypot.Bind == "" {
			return fmt.Errorf("runtime honeypot.bind must not be empty")
		}
		if r.Honeypot.ReadTimeoutMS <= 0 || r.Honeypot.MaxReadBytes <= 0 {
			return fmt.Errorf("runtime honeypot limits must be positive")
		}
		if r.Honeypot.CollisionPolicy != "" &&
			r.Honeypot.CollisionPolicy != "fail" &&
			r.Honeypot.CollisionPolicy != "skip" {
			return fmt.Errorf("runtime honeypot.collision_policy %q is invalid", r.Honeypot.CollisionPolicy)
		}
		if r.Honeypot.MaxConnections < 0 || r.Honeypot.MaxLogBytes < 0 {
			return fmt.Errorf("runtime honeypot bounds must be non-negative")
		}
	}
	if r.Reload.ConfirmTimeoutSeconds < 0 {
		return fmt.Errorf("runtime reload.confirm_timeout_seconds must be >= 0")
	}
	if r.Engine.MaxAlertsBytes < 0 || r.Autoblock.MaxEventLogBytes < 0 {
		return fmt.Errorf("runtime log byte caps must be >= 0")
	}
	if r.Autoblock.Enabled {
		if r.Autoblock.TTLSeconds <= 0 || r.Autoblock.MaxEntries <= 0 {
			return fmt.Errorf("runtime autoblock ttl and max must be positive")
		}
		if r.Autoblock.MinHits <= 0 || r.Autoblock.HitWindowSeconds <= 0 ||
			r.Autoblock.UDPMinHits <= 0 || r.Autoblock.UDPWindowSeconds <= 0 {
			return fmt.Errorf("runtime autoblock thresholds and windows must be positive")
		}
		if r.Autoblock.DenylistPath == "" || r.Autoblock.EventLogPath == "" {
			return fmt.Errorf("runtime autoblock paths are required")
		}
		for _, source := range r.Autoblock.Sources {
			if source != "honeypot" && source != "alerts" {
				return fmt.Errorf("runtime autoblock source %q is invalid", source)
			}
		}
	}
	if r.WatchdogSeconds < 0 {
		return fmt.Errorf("runtime watchdog_seconds must be >= 0")
	}
	return nil
}
