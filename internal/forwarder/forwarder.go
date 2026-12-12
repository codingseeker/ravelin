package forwarder

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codingseeker/ravelin/internal/runtimeconfig"
)

const (
	defaultQueueSize      = 256
	maxQueueSize          = 16384
	defaultWebhookTimeout = 3 * time.Second
	maxWebhookTimeout     = 15 * time.Second
	localSinkTimeout      = 2 * time.Second
)

type Stats struct {
	Enabled   bool   `json:"enabled"`
	Forwarded uint64 `json:"forwarded"`
	Dropped   uint64 `json:"dropped"`
	Errors    uint64 `json:"errors"`
}

type event struct {
	source string
	raw    string
}

type Forwarder struct {
	cfg            runtimeconfig.ForwardingConfig
	sources        map[string]string
	offsets        map[string]int64
	queue          chan event
	client         *http.Client
	transport      *http.Transport
	webhookTimeout time.Duration
	baseCtx        context.Context
	cancel         context.CancelFunc
	stopCh         chan struct{}
	stopOnce       sync.Once
	wg             sync.WaitGroup

	forwarded atomic.Uint64
	dropped   atomic.Uint64
	errors    atomic.Uint64
}

func New(cfg runtimeconfig.ForwardingConfig, paths runtimeconfig.Paths) *Forwarder {
	qSize := cfg.QueueSize
	if qSize <= 0 {
		qSize = defaultQueueSize
	} else if qSize > maxQueueSize {
		qSize = maxQueueSize
	}
	timeout := time.Duration(cfg.Webhook.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = defaultWebhookTimeout
	} else if timeout > maxWebhookTimeout {
		timeout = maxWebhookTimeout
	}
	sourceMap := map[string]string{}
	for _, src := range cfg.Sources {
		switch src {
		case "alerts":
			if paths.Alerts != "" {
				sourceMap["alerts"] = paths.Alerts
			}
		case "blocks":
			if paths.Blocks != "" {
				sourceMap["blocks"] = paths.Blocks
			}
		case "honeypot":
			if paths.Honeypot != "" {
				sourceMap["honeypot"] = paths.Honeypot
			}
		}
	}
	offsets := map[string]int64{}
	for _, path := range sourceMap {
		if info, err := os.Stat(path); err == nil {
			offsets[path] = info.Size()
		}
	}
	baseCtx, cancel := context.WithCancel(context.Background())
	dialTimeout := timeout
	if dialTimeout > 5*time.Second {
		dialTimeout = 5 * time.Second
	}
	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: dialTimeout}).DialContext,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: timeout,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
	}
	f := &Forwarder{
		cfg:            cfg,
		sources:        sourceMap,
		offsets:        offsets,
		queue:          make(chan event, qSize),
		transport:      transport,
		webhookTimeout: timeout,
		baseCtx:        baseCtx,
		cancel:         cancel,
		client:         &http.Client{Timeout: timeout, Transport: transport},
		stopCh:         make(chan struct{}),
	}
	return f
}

func (f *Forwarder) Start() {
	if f == nil || !f.cfg.Enabled {
		return
	}
	f.wg.Add(2)
	go f.dispatchLoop()
	go f.tailLoop()
}

func (f *Forwarder) Stop() {
	if f == nil {
		return
	}
	f.stopOnce.Do(func() {
		if f.cancel != nil {
			f.cancel()
		}
		close(f.stopCh)
		if f.transport != nil {
			f.transport.CloseIdleConnections()
		}
	})
	f.wg.Wait()
}

func (f *Forwarder) Stats() Stats {
	if f == nil {
		return Stats{}
	}
	return Stats{
		Enabled:   f.cfg.Enabled,
		Forwarded: f.forwarded.Load(),
		Dropped:   f.dropped.Load(),
		Errors:    f.errors.Load(),
	}
}

// Emit enqueues a JSON line without blocking; excess events are dropped and counted.
func (f *Forwarder) Emit(source, rawJSON string) {
	if f == nil || !f.cfg.Enabled {
		return
	}
	line := strings.TrimSpace(rawJSON)
	if line == "" {
		return
	}
	select {
	case <-f.stopCh:
		return
	case f.queue <- event{source: source, raw: line}:
	default:
		f.dropped.Add(1)
	}
}

func (f *Forwarder) tailLoop() {
	defer f.wg.Done()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-f.stopCh:
			return
		case <-ticker.C:
			f.pollOnce()
		}
	}
}

func (f *Forwarder) pollOnce() {
	for source, path := range f.sources {
		f.tailFile(source, path)
	}
}

func (f *Forwarder) tailFile(source, path string) {
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	offset := f.offsets[path]
	if info.Size() < offset {
		offset = 0
	}
	if info.Size() == offset {
		return
	}
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer func() { _ = file.Close() }()
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, 2*1024*1024))
	if err != nil || len(data) == 0 {
		return
	}
	lastNL := bytes.LastIndexByte(data, '\n')
	if lastNL < 0 {
		return
	}
	f.offsets[path] = offset + int64(lastNL+1)
	chunk := string(data[:lastNL+1])
	for _, line := range strings.Split(chunk, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			f.Emit(source, line)
		}
	}
}

func (f *Forwarder) dispatchLoop() {
	defer f.wg.Done()
	for {
		select {
		case <-f.stopCh:
			return
		case ev := <-f.queue:
			f.sendEvent(ev)
		}
	}
}

func (f *Forwarder) sendEvent(ev event) {
	if f.cfg.Journald.Enabled {
		if err := f.sendJournald(ev); err != nil {
			f.errors.Add(1)
		} else {
			f.forwarded.Add(1)
		}
	}
	if f.cfg.Syslog.Enabled {
		if err := f.sendSyslog(ev); err != nil {
			f.errors.Add(1)
		} else {
			f.forwarded.Add(1)
		}
	}
	if f.cfg.Webhook.Enabled {
		if err := f.sendWebhook(ev); err != nil {
			f.errors.Add(1)
		} else {
			f.forwarded.Add(1)
		}
	}
}

func (f *Forwarder) sendJournald(ev event) error {
	sock := f.cfg.Journald.Socket
	if sock == "" {
		sock = "/run/systemd/journal/socket"
	}
	ctx, cancel := context.WithTimeout(f.baseCtx, localSinkTimeout)
	defer cancel()
	conn, err := (&net.Dialer{Timeout: localSinkTimeout}).DialContext(ctx, "unixgram", sock)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetWriteDeadline(time.Now().Add(localSinkTimeout))
	msg := strings.ReplaceAll(ev.raw, "\n", " ")
	payload := fmt.Sprintf(
		"MESSAGE=%s\nSYSLOG_IDENTIFIER=ravelin\nPRIORITY=4\nRAVELIN_SOURCE=%s\n",
		msg, ev.source,
	)
	_, err = conn.Write([]byte(payload))
	return err
}

func (f *Forwarder) sendSyslog(ev event) error {
	addr := f.cfg.Syslog.Address
	if addr == "" {
		addr = "/dev/log"
	}
	tag := f.cfg.Syslog.Tag
	if tag == "" {
		tag = "ravelin"
	}
	line := fmt.Sprintf("<132>%s[%s]: %s\n", tag, ev.source, strings.ReplaceAll(ev.raw, "\n", " "))
	network := "udp"
	target := addr
	if strings.HasPrefix(addr, "/") {
		network = "unixgram"
	} else if strings.HasPrefix(addr, "udp://") {
		network = "udp"
		target = strings.TrimPrefix(addr, "udp://")
	} else if strings.HasPrefix(addr, "tcp://") {
		network = "tcp"
		target = strings.TrimPrefix(addr, "tcp://")
	}
	ctx, cancel := context.WithTimeout(f.baseCtx, localSinkTimeout)
	defer cancel()
	dialer := &net.Dialer{Timeout: localSinkTimeout}
	conn, err := dialer.DialContext(ctx, network, target)
	if err != nil && network == "unixgram" {
		conn, err = dialer.DialContext(ctx, "unix", target)
	}
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetWriteDeadline(time.Now().Add(localSinkTimeout))
	_, err = conn.Write([]byte(line))
	return err
}

func (f *Forwarder) sendWebhook(ev event) error {
	var raw any
	if err := json.Unmarshal([]byte(ev.raw), &raw); err != nil {
		raw = ev.raw
	}
	body, err := json.Marshal(map[string]any{
		"source": ev.source,
		"event":  raw,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(f.baseCtx, f.webhookTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.cfg.Webhook.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if f.cfg.Webhook.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+f.cfg.Webhook.BearerToken)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook status %d", resp.StatusCode)
	}
	return nil
}
