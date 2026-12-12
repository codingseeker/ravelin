package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	Family = "inet"
	Table  = "ravelin"
)

type Status struct {
	Present     bool
	DefaultDeny bool
	Error       string
}

type nftDoc struct {
	Nftables []struct {
		Chain *struct {
			Name   string `json:"name"`
			Policy string `json:"policy"`
		} `json:"chain"`
	} `json:"nftables"`
}

func Check(ctx context.Context, nftPath string) Status {
	cmd := exec.CommandContext(ctx, nftPath, "-j", "list", "table", Family, Table)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		var execErr *exec.Error
		if errors.As(err, &execErr) {
			return Status{Present: false, Error: execErr.Error()}
		}
		var pathErr *os.PathError
		if errors.As(err, &pathErr) &&
			(pathErr.Op == "fork/exec" || pathErr.Op == "start") {
			return Status{Present: false, Error: pathErr.Error()}
		}
		message := strings.ToLower(strings.TrimSpace(stderr.String() + stdout.String()))
		if strings.Contains(message, "no such file or directory") ||
			strings.Contains(message, "does not exist") ||
			strings.Contains(message, "not found") {
			return Status{Present: false}
		}
		return Status{Present: false, Error: strings.TrimSpace(stderr.String())}
	}
	var doc nftDoc
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		return Status{Present: false, Error: fmt.Sprintf("invalid nft JSON: %v", err)}
	}
	policies := map[string]string{}
	for _, item := range doc.Nftables {
		if item.Chain != nil {
			policies[item.Chain.Name] = item.Chain.Policy
		}
	}
	return Status{
		Present:     true,
		DefaultDeny: policies["input"] == "drop" && policies["forward"] == "drop",
	}
}

type CommandOptions struct {
	PythonBin      string
	ApplyScript    string
	PolicyPath     string
	RuntimePath    string
	LockPath       string
	NftPath        string
	RollbackFile   string
	SafeApply      bool
	ConfirmTimeout int
	Timeout        time.Duration
}

func run(ctx context.Context, options CommandOptions, extra ...string) (string, error) {
	args := []string{options.ApplyScript, "--policy", options.PolicyPath}
	if options.RuntimePath != "" {
		args = append(args, "--runtime", options.RuntimePath)
	}
	if options.LockPath != "" {
		args = append(args, "--lock", options.LockPath)
	}
	if options.NftPath != "" {
		args = append(args, "--nft", options.NftPath)
	}
	if options.RollbackFile != "" {
		args = append(args, "--rollback-file", options.RollbackFile)
	}
	if options.SafeApply {
		args = append(args, "--safe-apply")
		if options.ConfirmTimeout > 0 {
			args = append(args, "--confirm-timeout", strconv.Itoa(options.ConfirmTimeout))
		}
	}
	args = append(args, extra...)
	timeout := options.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, options.PythonBin, args...)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	err := cmd.Run()
	text := strings.TrimSpace(output.String())
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return text, fmt.Errorf("apply timed out after %s", timeout)
		}
		return text, fmt.Errorf("%v: %s", err, text)
	}
	return text, nil
}

func Apply(ctx context.Context, options CommandOptions) (string, error) {
	return run(ctx, options)
}

func Validate(ctx context.Context, options CommandOptions) (string, error) {
	options.SafeApply = false
	return run(ctx, options, "--validate")
}

func Confirm(ctx context.Context, options CommandOptions) (string, error) {
	options.SafeApply = false
	return run(ctx, options, "--confirm")
}

func Rollback(ctx context.Context, options CommandOptions) (string, error) {
	options.SafeApply = false
	return run(ctx, options, "--rollback")
}
