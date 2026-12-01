package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
)

func TestClientCLIFailClosedAndFlags(t *testing.T) {
	const p1 = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	const p2Upper = "2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824"
	const p2Canonical = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"

	// Fail closed when neither -pin nor -insecure is passed.
	if _, err := parseClientArgs([]string{"-server", "127.0.0.1:3389"}, io.Discard); err == nil {
		t.Fatal("expected fail-closed error when neither -pin nor -insecure is provided")
	}

	// Invalid -pin fails loudly, even when -insecure is also set.
	if _, err := parseClientArgs([]string{"-pin", "bad-pin"}, io.Discard); err == nil {
		t.Fatal("expected error on invalid -pin")
	}
	if _, err := parseClientArgs([]string{"-pin", p1 + ",,", "-insecure"}, io.Discard); err == nil {
		t.Fatal("expected error on malformed CSV -pin even with -insecure")
	}

	// Single pin.
	cfg, err := parseClientArgs([]string{"-pin", p1}, io.Discard)
	if err != nil {
		t.Fatalf("single -pin failed: %v", err)
	}
	if cfg.Insecure || len(cfg.CertPins) != 1 || cfg.CertPins[0].String() != p1 {
		t.Fatalf("unexpected single-pin config: %+v", cfg)
	}

	// Comma-separated multi-pin with mixed prefix/casing.
	cfg, err = parseClientArgs([]string{"-pin", p1 + ", " + p2Upper}, io.Discard)
	if err != nil {
		t.Fatalf("multi -pin failed: %v", err)
	}
	if len(cfg.CertPins) != 2 || cfg.CertPins[0].String() != p1 || cfg.CertPins[1].String() != p2Canonical {
		t.Fatalf("unexpected multi-pin config: %+v", cfg)
	}

	// Explicit -insecure override.
	cfg, err = parseClientArgs([]string{"-insecure"}, io.Discard)
	if err != nil {
		t.Fatalf("-insecure failed: %v", err)
	}
	if !cfg.Insecure || len(cfg.CertPins) != 0 {
		t.Fatalf("unexpected -insecure config: %+v", cfg)
	}
}

func TestClientCLIPSKPrecedenceAndErrors(t *testing.T) {
	t.Run("dev_default", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "")
		cfg, err := parseClientArgs([]string{"-insecure"}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientArgs: %v", err)
		}
		if string(cfg.PSK) != "change-this-super-secret-key" {
			t.Fatalf("default PSK = %q", cfg.PSK)
		}
	})

	t.Run("env_and_explicit_psk_precedence", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "env-client-psk")
		cfg, err := parseClientArgs([]string{"-insecure"}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientArgs(env): %v", err)
		}
		if string(cfg.PSK) != "env-client-psk" {
			t.Fatalf("PSK = %q, want env-client-psk", cfg.PSK)
		}

		cfg, err = parseClientArgs([]string{"-insecure", "-psk", "change-this-super-secret-key"}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientArgs(-psk default): %v", err)
		}
		if string(cfg.PSK) != "env-client-psk" {
			t.Fatalf("explicit default -psk PSK = %q, want env-client-psk", cfg.PSK)
		}

		cfg, err = parseClientArgs([]string{"-insecure", "-psk", "flag-client-psk"}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientArgs(-psk): %v", err)
		}
		if string(cfg.PSK) != "flag-client-psk" {
			t.Fatalf("PSK = %q, want flag-client-psk", cfg.PSK)
		}

		if _, err := parseClientArgs([]string{"-insecure", "-psk", ""}, io.Discard); err == nil {
			t.Fatal("expected error for explicit empty -psk even with RDP_BROKER_PSK set")
		}
	})

	t.Run("psk_file_precedence_and_errors", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "env-client-psk")
		pskPath := filepath.Join(t.TempDir(), "client.psk")
		if err := os.WriteFile(pskPath, []byte("file-client-psk\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := parseClientArgs([]string{"-insecure", "-psk", "flag-client-psk", "-psk-file", pskPath}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientArgs(-psk-file): %v", err)
		}
		if string(cfg.PSK) != "file-client-psk" {
			t.Fatalf("PSK = %q, want file-client-psk", cfg.PSK)
		}

		if _, err := parseClientArgs([]string{"-insecure", "-psk-file", filepath.Join(t.TempDir(), "missing.psk")}, io.Discard); err == nil {
			t.Fatal("expected error for missing -psk-file")
		}
		emptyPath := filepath.Join(t.TempDir(), "empty.psk")
		if err := os.WriteFile(emptyPath, []byte("\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := parseClientArgs([]string{"-insecure", "-psk-file", emptyPath}, io.Discard); err == nil {
			t.Fatal("expected error for empty -psk-file")
		}
	})
}

func TestClientCLITransportMode(t *testing.T) {
	cfg, err := parseClientArgs([]string{"-insecure"}, io.Discard)
	if err != nil {
		t.Fatalf("default -transport failed: %v", err)
	}
	if cfg.Transport != transport.TransportAuto {
		t.Fatalf("default Transport = %q, want %q", cfg.Transport, transport.TransportAuto)
	}

	valid := []string{"", "auto", "AUTO", "udp", "UDP", "tcp", " Tcp "}
	for _, raw := range valid {
		cfg, err := parseClientArgs([]string{"-insecure", "-transport", raw}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientArgs(-transport %q) unexpected error: %v", raw, err)
		}
		if cfg.Transport != transport.TransportMode(raw) {
			t.Fatalf("-transport %q -> %q, want %q", raw, cfg.Transport, raw)
		}
	}

	if _, err := parseClientArgs([]string{"-insecure", "-transport", "quic"}, io.Discard); err == nil {
		t.Fatal("expected error for invalid -transport quic")
	}
}

func TestClientCLILogLevelFlag(t *testing.T) {
	cfg, err := parseClientArgs([]string{"-insecure"}, io.Discard)
	if err != nil {
		t.Fatalf("default -log-level failed: %v", err)
	}
	if cfg.LogLevel != "info" {
		t.Fatalf("default LogLevel = %q, want info", cfg.LogLevel)
	}

	cfg, err = parseClientArgs([]string{"-insecure", "-log-level", "DEBUG"}, io.Discard)
	if err != nil {
		t.Fatalf("-log-level DEBUG failed: %v", err)
	}
	if cfg.LogLevel != "debug" {
		t.Fatalf("LogLevel = %q, want debug", cfg.LogLevel)
	}

	for _, bad := range []string{"", "warn", "trace", "error", "verbose"} {
		if _, err := parseClientArgs([]string{"-insecure", "-log-level", bad}, io.Discard); err == nil {
			t.Fatalf("expected error for invalid -log-level %q", bad)
		}
	}
}

func TestClientCLIDiagOutFlag(t *testing.T) {
	diagPath := filepath.Join(t.TempDir(), "bundle.json")
	opts, err := parseClientCLI([]string{"-insecure", "-diag-out", diagPath}, io.Discard)
	if err != nil {
		t.Fatalf("parseClientCLI(-diag-out): %v", err)
	}
	if opts.DiagOut != diagPath {
		t.Fatalf("DiagOut = %q, want %q", opts.DiagOut, diagPath)
	}

	sigCh := make(chan os.Signal, 1)
	go func() {
		time.Sleep(100 * time.Millisecond)
		sigCh <- os.Interrupt
	}()

	var stdout, stderr bytes.Buffer
	code := runClient([]string{
		"-server", "127.0.0.1:1",
		"-socks", "127.0.0.1:0",
		"-insecure",
		"-psk", "cli-diag-secret-psk",
		"-diag-out", diagPath,
	}, &stdout, &stderr, sigCh)
	if code != 0 {
		t.Fatalf("runClient exit = %d, want 0\nstderr:\n%s", code, stderr.String())
	}

	raw, err := os.ReadFile(diagPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", diagPath, err)
	}
	if strings.Contains(string(raw), "cli-diag-secret-psk") {
		t.Fatalf("exported diagnostic bundle leaked PSK:\n%s", string(raw))
	}
	var bundle client.DiagnosticBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("Unmarshal bundle: %v", err)
	}
	if bundle.Config.ServerAddr != "127.0.0.1:1" || len(bundle.Logs) == 0 {
		t.Fatalf("unexpected bundle content: config=%+v logs=%d", bundle.Config, len(bundle.Logs))
	}
}

func TestClientCLITUIFlagValidation(t *testing.T) {
	t.Parallel()

	opts, err := parseClientCLI([]string{"-insecure"}, io.Discard)
	if err != nil {
		t.Fatalf("default parseClientCLI failed: %v", err)
	}
	if opts.TUIMode != tui.ModeAuto {
		t.Fatalf("default TUIMode = %q, want %q", opts.TUIMode, tui.ModeAuto)
	}

	for _, tc := range []struct {
		raw  string
		want tui.Mode
	}{
		{"auto", tui.ModeAuto},
		{"ON", tui.ModeOn},
		{" Off ", tui.ModeOff},
	} {
		opts, err := parseClientCLI([]string{"-insecure", "-tui", tc.raw}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientCLI(-tui %q) failed: %v", tc.raw, err)
		}
		if opts.TUIMode != tc.want {
			t.Fatalf("-tui %q -> %q, want %q", tc.raw, opts.TUIMode, tc.want)
		}
	}

	for _, bad := range []string{"", "yes", "true", "gui"} {
		if _, err := parseClientCLI([]string{"-insecure", "-tui", bad}, io.Discard); err == nil {
			t.Fatalf("expected error for invalid -tui %q", bad)
		}
	}
}

func TestClientCLINonTTYAutoFallbackAndOnDispatch(t *testing.T) {
	origRunTUI := runTUI
	t.Cleanup(func() { runTUI = origRunTUI })

	t.Run("auto_non_tty_falls_back_to_plain_logs", func(t *testing.T) {
		tuiCalled := false
		runTUI = func(context.Context, tui.Client, tui.Options) error {
			tuiCalled = true
			return nil
		}

		sigCh := make(chan os.Signal, 1)
		go func() {
			time.Sleep(80 * time.Millisecond)
			sigCh <- os.Interrupt
		}()

		var stdout, stderr bytes.Buffer
		code := runClient([]string{
			"-server", "127.0.0.1:1",
			"-socks", "127.0.0.1:0",
			"-insecure",
			"-tui=auto",
		}, &stdout, &stderr, sigCh)
		if code != 0 {
			t.Fatalf("runClient(-tui=auto) exit = %d, want 0\nstderr:\n%s", code, stderr.String())
		}
		if tuiCalled {
			t.Fatal("expected -tui=auto on non-TTY buffers not to launch TUI")
		}
		if !strings.Contains(stderr.String(), "SOCKS5 proxy listening") {
			t.Fatalf("expected plain structured logs on stderr, got:\n%s", stderr.String())
		}
	})

	t.Run("tui_off_emits_plain_logs", func(t *testing.T) {
		tuiCalled := false
		runTUI = func(context.Context, tui.Client, tui.Options) error {
			tuiCalled = true
			return nil
		}

		sigCh := make(chan os.Signal, 1)
		go func() {
			time.Sleep(80 * time.Millisecond)
			sigCh <- os.Interrupt
		}()

		var stdout, stderr bytes.Buffer
		code := runClient([]string{
			"-server", "127.0.0.1:1",
			"-socks", "127.0.0.1:0",
			"-insecure",
			"-tui=off",
		}, &stdout, &stderr, sigCh)
		if code != 0 {
			t.Fatalf("runClient(-tui=off) exit = %d, want 0\nstderr:\n%s", code, stderr.String())
		}
		if tuiCalled {
			t.Fatal("expected -tui=off not to launch TUI")
		}
		if !strings.Contains(stderr.String(), "SOCKS5 proxy listening") {
			t.Fatalf("expected plain structured logs on stderr, got:\n%s", stderr.String())
		}
	})

	t.Run("tui_on_launches_tui_and_shuts_down", func(t *testing.T) {
		tuiCalled := false
		runTUI = func(_ context.Context, c tui.Client, _ tui.Options) error {
			tuiCalled = true
			if c == nil || c.LogStore() == nil {
				t.Fatal("expected non-nil client and LogStore")
			}
			return nil
		}

		var stdout, stderr bytes.Buffer
		code := runClient([]string{
			"-server", "127.0.0.1:1",
			"-socks", "127.0.0.1:0",
			"-insecure",
			"-tui=on",
		}, &stdout, &stderr, nil)
		if code != 0 {
			t.Fatalf("runClient(-tui=on) exit = %d, want 0\nstderr:\n%s", code, stderr.String())
		}
		if !tuiCalled {
			t.Fatal("expected -tui=on to launch TUI")
		}
	})
}
