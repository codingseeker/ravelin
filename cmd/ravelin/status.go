package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

type statusState struct {
	OK              bool        `json:"ok"`
	KernelTable     string      `json:"kernel_table"`
	DefaultDeny     bool        `json:"default_deny"`
	EngineEnabled   bool        `json:"engine_enabled"`
	Engine          childStatus `json:"engine"`
	HoneypotEnabled bool        `json:"honeypot_enabled"`
	Honeypot        childStatus `json:"honeypot"`
}
type childStatus struct {
	Running  bool `json:"running"`
	PID      int  `json:"pid"`
	Restarts int  `json:"restarts"`
	LastExit *int `json:"last_exit"`
}
type statusMetrics struct {
	Packets  uint64 `json:"packets_inspected"`
	Alerts   uint64 `json:"alerts_emitted"`
	Drops    uint64 `json:"drops"`
	Active   int    `json:"active_denylist_count"`
	Restarts struct {
		Total int `json:"total"`
	} `json:"child_restarts"`
}
type statusPaths struct {
	Denylist string `json:"denylist"`
	Alerts   string `json:"alerts"`
	Honeypot string `json:"honeypot"`
	Blocks   string `json:"blocks"`
}
type statusRuntime struct {
	Paths statusPaths `json:"paths"`
}
type statusBlock struct {
	IP      string  `json:"ip"`
	Expires float64 `json:"expires"`
	Reason  string  `json:"reason"`
	SID     int     `json:"sid"`
}
type statusDenylist struct {
	Entries []statusBlock `json:"entries"`
	IPs     []string      `json:"ips"`
}
type statusEvent struct {
	TS      string `json:"ts"`
	Event   string `json:"event"`
	SID     int    `json:"sid"`
	Msg     string `json:"msg"`
	Src     string `json:"src"`
	SrcIP   string `json:"src_ip"`
	Sport   int    `json:"sport"`
	SrcPort int    `json:"src_port"`
	Dport   int    `json:"dport"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
	IP      string `json:"ip"`
}
type statusView struct {
	Source     string        `json:"source"`
	Firewall   statusState   `json:"firewall"`
	Metrics    statusMetrics `json:"metrics"`
	Blocks     []statusBlock `json:"blocks"`
	ActiveIPv4 int           `json:"active_ipv4_blocks"`
	ActiveIPv6 int           `json:"active_ipv6_blocks"`
	Recent     []statusEvent `json:"recent_events"`
	RuleHits   []sidCount    `json:"rule_hits"`
	Errors     []string      `json:"errors,omitempty"`
}
type sidCount struct {
	SID   int    `json:"sid"`
	Msg   string `json:"msg"`
	Count int    `json:"count"`
}

func readStatusJSON(client *http.Client, url string, out any) error {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %s", resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return err
	}
	return nil
}

func statusLog(path string, limit int) []statusEvent {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	lines := make([]string, 0, limit)
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 4096), 1<<20)
	for s.Scan() {
		lines = append(lines, s.Text())
		if len(lines) > limit {
			lines = lines[1:]
		}
	}
	out := make([]statusEvent, 0, len(lines))
	for _, line := range lines {
		var e statusEvent
		if json.Unmarshal([]byte(line), &e) == nil {
			out = append(out, e)
		}
	}
	return out
}

func collectStatus(apiURL, runtimePath string, client *http.Client, now time.Time) statusView {
	v := statusView{Source: "files"}
	var health statusState
	var metrics statusMetrics
	base := strings.TrimRight(apiURL, "/")
	errHealth := readStatusJSON(client, base+"/health", &health)
	errMetrics := readStatusJSON(client, base+"/metrics", &metrics)
	if errHealth == nil {
		v.Firewall = health
	}
	if errMetrics == nil {
		v.Metrics = metrics
	}
	if errHealth == nil && errMetrics == nil {
		v.Source = "api"
	}
	var runtime statusRuntime
	if data, err := os.ReadFile(runtimePath); err == nil {
		_ = json.Unmarshal(data, &runtime)
	}
	paths := runtime.Paths
	if paths.Denylist == "" {
		paths.Denylist = "/run/ravelin/denylist.json"
	}
	if paths.Alerts == "" {
		paths.Alerts = "/var/log/ravelin/alerts.jsonl"
	}
	if paths.Honeypot == "" {
		paths.Honeypot = "/var/log/ravelin/honeypot.jsonl"
	}
	if paths.Blocks == "" {
		paths.Blocks = "/var/log/ravelin/blocks.jsonl"
	}
	if errHealth != nil {
		v.Errors = append(v.Errors, "health API: "+errHealth.Error())
	}
	if errMetrics != nil {
		v.Errors = append(v.Errors, "metrics API: "+errMetrics.Error())
	}
	data, err := os.ReadFile(paths.Denylist)
	if err == nil {
		var d statusDenylist
		if json.Unmarshal(data, &d) == nil {
			if len(d.Entries) > 0 {
				for _, b := range d.Entries {
					if b.Expires > float64(now.Unix()) {
						v.Blocks = append(v.Blocks, b)
					}
				}
			} else {
				for _, ip := range d.IPs {
					v.Blocks = append(v.Blocks, statusBlock{IP: ip, Expires: float64(now.Add(time.Hour).Unix()), Reason: "legacy"})
				}
			}
		}
	}
	if v.Source == "files" {
		v.Metrics.Active = len(v.Blocks)
	}
	for _, block := range v.Blocks {
		if strings.Contains(block.IP, ":") {
			v.ActiveIPv6++
		} else {
			v.ActiveIPv4++
		}
	}
	alerts := statusLog(paths.Alerts, 1000)
	honeypot := statusLog(paths.Honeypot, 1000)
	blocks := statusLog(paths.Blocks, 1000)
	if v.Source == "files" {
		v.Metrics.Alerts = uint64(len(alerts))
		for _, e := range alerts {
			if strings.EqualFold(e.Verdict, "drop") {
				v.Metrics.Drops++
			}
		}
	}
	all := append(append(alerts, honeypot...), blocks...)
	sort.SliceStable(all, func(i, j int) bool { return all[i].TS < all[j].TS })
	counts := map[int]*sidCount{}
	for _, e := range alerts {
		if e.SID > 0 {
			c := counts[e.SID]
			if c == nil {
				c = &sidCount{SID: e.SID, Msg: e.Msg}
				counts[e.SID] = c
			}
			c.Count++
			if c.Msg == "" {
				c.Msg = e.Msg
			}
		}
	}
	for _, c := range counts {
		v.RuleHits = append(v.RuleHits, *c)
	}
	sort.Slice(v.RuleHits, func(i, j int) bool {
		if v.RuleHits[i].Count == v.RuleHits[j].Count {
			return v.RuleHits[i].SID < v.RuleHits[j].SID
		}
		return v.RuleHits[i].Count > v.RuleHits[j].Count
	})
	if len(v.RuleHits) > 5 {
		v.RuleHits = v.RuleHits[:5]
	}
	if len(all) > 8 {
		all = all[len(all)-8:]
	}
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	v.Recent = all
	sort.Slice(v.Blocks, func(i, j int) bool { return v.Blocks[i].Expires > v.Blocks[j].Expires })
	if len(v.Blocks) > 10 {
		v.Blocks = v.Blocks[:10]
	}
	return v
}

func renderStatus(w io.Writer, v statusView, width int, now time.Time) {
	line := func(s string) { fmt.Fprintln(w, truncateStatus(s, width)) }
	line("Ravelin status  [" + v.Source + "]")
	if v.Source == "api" {
		line(fmt.Sprintf("Firewall: table %s | default_deny=%t | daemon_ok=%t", v.Firewall.KernelTable, v.Firewall.DefaultDeny, v.Firewall.OK))
		line(fmt.Sprintf("Engine: %s pid=%d restarts=%d | Honeypot: %s pid=%d restarts=%d", stateText(v.Firewall.Engine), v.Firewall.Engine.PID, v.Firewall.Engine.Restarts, stateText(v.Firewall.Honeypot), v.Firewall.Honeypot.PID, v.Firewall.Honeypot.Restarts))
	} else {
		line("Firewall: daemon/API unavailable; see errors below")
	}
	line(fmt.Sprintf("Counters: inspected=%d alerts=%d drops=%d active_blocks=%d (IPv4=%d IPv6=%d) restarts=%d", v.Metrics.Packets, v.Metrics.Alerts, v.Metrics.Drops, v.Metrics.Active, v.ActiveIPv4, v.ActiveIPv6, v.Metrics.Restarts.Total))
	line("Active blocks (top 10):")
	if len(v.Blocks) == 0 {
		line("  none")
	}
	for _, b := range v.Blocks {
		ttl := time.Until(time.Unix(int64(b.Expires), 0))
		if !now.IsZero() {
			ttl = time.Unix(int64(b.Expires), 0).Sub(now)
		}
		line(fmt.Sprintf("  %-39s %-12s ttl=%s", b.IP, b.Reason, ttl.Round(time.Second)))
	}
	line("Rule hits (top 5):")
	if len(v.RuleHits) == 0 {
		line("  none")
	}
	for _, r := range v.RuleHits {
		line(fmt.Sprintf("  sid=%d hits=%d %s", r.SID, r.Count, r.Msg))
	}
	line("Recent events:")
	if len(v.Recent) == 0 {
		line("  none")
	}
	for _, e := range v.Recent {
		ip := e.Src
		if ip == "" {
			ip = e.SrcIP
		}
		port := e.Sport
		if port == 0 {
			port = e.SrcPort
		}
		detail := fmt.Sprintf("%s %s sid=%d %s %s:%s", e.TS, e.Event, e.SID, e.Msg, ip, portText(port))
		if e.SID == 0 {
			detail = strings.TrimSpace(strings.ReplaceAll(detail, "sid=0", ""))
		}
		line("  " + detail)
	}
	for _, e := range v.Errors {
		line("Note: " + e)
	}
}
func stateText(s childStatus) string {
	if s.Running {
		return "running"
	}
	return "stopped"
}
func portText(n int) string {
	if n == 0 {
		return "-"
	}
	return strconv.Itoa(n)
}
func truncateStatus(s string, width int) string {
	if width <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= width {
		return s
	}
	if width < 4 {
		return string(r[:width])
	}
	return string(r[:width-3]) + "..."
}

func runStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	apiURL := fs.String("api", "http://127.0.0.1:9191", "local control API base URL")
	runtime := fs.String("runtime", "/run/ravelin/runtime.json", "runtime state file")
	jsonOut := fs.Bool("json", false, "emit JSON")
	watch := fs.Bool("watch", false, "refresh continuously")
	interval := fs.Duration("interval", 2*time.Second, "watch refresh interval")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *interval <= 0 {
		fmt.Fprintln(stderr, "status: interval must be positive")
		return 2
	}
	client := &http.Client{Timeout: 2 * time.Second}
	once := func() {
		v := collectStatus(*apiURL, *runtime, client, time.Now())
		if *jsonOut {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(v)
		} else {
			if *watch {
				fmt.Fprint(stdout, "\033[H\033[2J")
			}
			width, _ := strconv.Atoi(os.Getenv("COLUMNS"))
			renderStatus(stdout, v, width, time.Now())
		}
	}
	if !*watch {
		once()
		return 0
	}
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		once()
		<-ticker.C
	}
}
