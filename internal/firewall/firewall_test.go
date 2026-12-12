package firewall

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func writeNft(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nft")
	script := "#!/bin/sh\n" + body
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckReportsMissingTable(t *testing.T) {
	nft := writeNft(t, "echo 'no such file or directory' >&2\nexit 1\n")
	status := Check(context.Background(), nft)
	if status.Present {
		t.Fatalf("expected a missing table, got %+v", status)
	}
}

func TestCheckRequiresInputAndForwardDrop(t *testing.T) {
	body := `cat <<'EOF'
{"nftables":[{"chain":{"name":"inspect","policy":"accept"}},` +
		`{"chain":{"name":"input","policy":"drop"}},` +
		`{"chain":{"name":"forward","policy":"drop"}}]}
EOF
`
	status := Check(context.Background(), writeNft(t, body))
	if !status.Present || !status.DefaultDeny {
		t.Fatalf("expected default-deny, got %+v", status)
	}
}

func TestCheckRejectsAcceptInput(t *testing.T) {
	body := `cat <<'EOF'
{"nftables":[{"chain":{"name":"input","policy":"accept"}},` +
		`{"chain":{"name":"forward","policy":"drop"}}]}
EOF
`
	status := Check(context.Background(), writeNft(t, body))
	if !status.Present || status.DefaultDeny {
		t.Fatalf("expected present but not default-deny, got %+v", status)
	}
}

func TestCheckReportsUnexpectedError(t *testing.T) {
	nft := writeNft(t, "echo 'operation not permitted' >&2\nexit 1\n")
	status := Check(context.Background(), nft)
	if status.Present || status.Error == "" {
		t.Fatalf("expected an error status, got %+v", status)
	}
}

func TestCheckReportsMissingBinary(t *testing.T) {
	status := Check(context.Background(),
		filepath.Join(t.TempDir(), "does-not-exist"))
	if status.Present || status.Error == "" {
		t.Fatalf("expected a missing-binary error, got %+v", status)
	}
}
