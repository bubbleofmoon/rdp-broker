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

func TestClientCLILinkPrecedenceConflictAndRedaction(t *testing.T) {
	const hexPin = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	envLink := "rdpbroker://env-secret-key@198.51.100.10:3389?pin=" + hexPin + "&sni=env.example.com"
	flagLink := "rdpbroker://flag-secret-key@203.0.113.20:4443?pin=" + hexPin + "#flagnode"
	fileLink := "rdpbroker://file-secret-key@192.0.2.30:5555?pin=" + hexPin

	t.Run("env_flag_file_precedence", func(t *testing.T) {
		t.Setenv("RDP_BROKER_LINK", envLink)
		cfg, err := parseClientArgs(nil, io.Discard)
		if err != nil {
			t.Fatalf("parseClientArgs(env link): %v", err)
		}
		if cfg.ServerAddr != "198.51.100.10:3389" || string(cfg.PSK) != "env-secret-key" || cfg.SNI != "env.example.com" || len(cfg.CertPins) != 1 || cfg.CertPins[0].Hex() != hexPin {
			t.Fatalf("unexpected env link cfg: %+v", cfg)
		}

		opts, err := parseClientCLI([]string{"-link", flagLink}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientCLI(-link): %v", err)
		}
		if !opts.LinkFromCLIFlag || opts.Config.ServerAddr != "203.0.113.20:4443" || string(opts.Config.PSK) != "flag-secret-key" {
			t.Fatalf("unexpected -link opts: %+v", opts)
		}

		linkPath := filepath.Join(t.TempDir(), "broker.link")
		if err := os.WriteFile(linkPath, []byte(fileLink+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		opts, err = parseClientCLI([]string{"-link", flagLink, "-link-file", linkPath}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientCLI(-link-file): %v", err)
		}
		if opts.LinkFromCLIFlag || opts.Config.ServerAddr != "192.0.2.30:5555" || string(opts.Config.PSK) != "file-secret-key" {
			t.Fatalf("unexpected -link-file opts: %+v", opts)
		}
	})

	t.Run("fails_closed_on_conflicting_flags", func(t *testing.T) {
		t.Setenv("RDP_BROKER_LINK", "")
		for _, conflict := range [][]string{
			{"-link", flagLink, "-server", "127.0.0.1:3389"},
			{"-link", flagLink, "-pin", "sha256:" + hexPin},
			{"-link", flagLink, "-sni", "other.example.com"},
			{"-link", flagLink, "-psk", "other"},
			{"-link", flagLink, "-psk-file", "some.psk"},
			{"-link", flagLink, "-insecure"},
		} {
			if _, err := parseClientCLI(conflict, io.Discard); err == nil {
				t.Fatalf("expected conflict error for %v", conflict)
			}
		}
	})

	t.Run("flag_link_warns_and_redacts_in_diag", func(t *testing.T) {
		t.Setenv("RDP_BROKER_LINK", "")
		diagPath := filepath.Join(t.TempDir(), "link-diag.json")
		localLink := "rdpbroker://flag-link-secret@127.0.0.1:1?pin=" + hexPin
		sigCh := make(chan os.Signal, 1)
		go func() {
			time.Sleep(100 * time.Millisecond)
			sigCh <- os.Interrupt
		}()

		var stdout, stderr bytes.Buffer
		code := runClient([]string{
			"-link", localLink,
			"-socks", "127.0.0.1:0",
			"-diag-out", diagPath,
		}, &stdout, &stderr, sigCh)
		if code != 0 {
			t.Fatalf("runClient(-link) exit = %d, stderr=%s", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "prefer -link-file or RDP_BROKER_LINK") {
			t.Fatalf("expected -link process-list warning in stderr, got:\n%s", stderr.String())
		}
		if strings.Contains(stderr.String(), "flag-link-secret") {
			t.Fatalf("stderr leaked link secret:\n%s", stderr.String())
		}
		raw, err := os.ReadFile(diagPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "\"server_addr\"") || strings.Contains(string(raw), "flag-link-secret") {
			t.Fatalf("diagnostic bundle leaked link secret:\n%s", string(raw))
		}
	})

	t.Run("flag_link_warns_on_doctor_and_redacts_bundle", func(t *testing.T) {
		t.Setenv("RDP_BROKER_LINK", "")
		localLink := "rdpbroker://doctor-link-secret@127.0.0.1:1?pin=" + hexPin
		var stdout, stderr bytes.Buffer
		_ = runClient([]string{
			"-link", localLink,
			"-doctor",
		}, &stdout, &stderr, nil)
		if !strings.Contains(stderr.String(), "prefer -link-file or RDP_BROKER_LINK") {
			t.Fatalf("expected -link warning during -doctor, got:\n%s", stderr.String())
		}
		if strings.Contains(stderr.String(), "doctor-link-secret") || strings.Contains(stdout.String(), "doctor-link-secret") {
			t.Fatalf("doctor output leaked link secret")
		}
	})
}

func TestClientCLISpeedTestFlagValidation(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{"-insecure", "-doctor", "-speedtest"},
		{"-insecure", "-speedtest-no-upload"},
		{"-insecure", "-speedtest-bytes", "1000"},
		{"-insecure", "-speedtest", "-speedtest-bytes", "0"},
		{"-insecure", "-speedtest", "-speedtest-bytes", "-5"},
	} {
		if _, err := parseClientCLI(args, io.Discard); err == nil {
			t.Fatalf("parseClientCLI(%v) succeeded, want error", args)
		}
	}

	opts, err := parseClientCLI([]string{
		"-insecure",
		"-speedtest",
		"-speedtest-bytes", "2048",
		"-speedtest-no-upload",
	}, io.Discard)
	if err != nil {
		t.Fatalf("valid -speedtest flags failed: %v", err)
	}
	if !opts.SpeedTest || opts.SpeedTestOpts.DownloadBytes != 2048 || !opts.SpeedTestOpts.SkipUpload {
		t.Fatalf("unexpected speedtest opts: %+v", opts.SpeedTestOpts)
	}
}
