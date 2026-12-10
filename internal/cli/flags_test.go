package cli_test

import (
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/cli"
)

func TestRequireOnlyFlags(t *testing.T) {
	t.Parallel()

	visited := map[string]bool{
		"stop":  true,
		"admin": true,
	}
	if err := cli.RequireOnlyFlags(visited, "-stop", "stop", "admin", "state-file", "tui"); err != nil {
		t.Fatalf("RequireOnlyFlags unexpected error for allowed flags: %v", err)
	}

	visited["no-update-check"] = true
	visited["log-level"] = true
	err := cli.RequireOnlyFlags(visited, "-stop", "stop", "admin", "state-file", "tui")
	if err == nil || !strings.Contains(err.Error(), "cannot be combined with -stop") {
		t.Fatalf("RequireOnlyFlags error = %v, want sorted deterministic conflict", err)
	}
	if err.Error() != "-log-level cannot be combined with -stop" {
		t.Fatalf("RequireOnlyFlags error = %q, want %q", err.Error(), "-log-level cannot be combined with -stop")
	}
}

func TestRejectFlags(t *testing.T) {
	t.Parallel()

	visited := map[string]bool{"link": true}
	if err := cli.RejectFlags(visited, "cannot combine connection link with -%s", "server", "psk"); err != nil {
		t.Fatalf("RejectFlags unexpected error: %v", err)
	}

	visited["psk"] = true
	err := cli.RejectFlags(visited, "cannot combine connection link with -%s", "server", "psk")
	if err == nil || err.Error() != "cannot combine connection link with -psk" {
		t.Fatalf("RejectFlags error = %v, want deterministic forbidden flag error", err)
	}
}
