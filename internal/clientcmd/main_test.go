package clientcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

func TestRunClientExitsOnUnexpectedListenerClose(t *testing.T) {
	for _, mode := range []string{"off", "on"} {
		t.Run(mode, func(t *testing.T) {
			deps := clientRunnerDeps{
				listenTCP: func(network, address string) (net.Listener, error) {
					ln, err := net.Listen(network, address)
					if err != nil {
						return nil, err
					}
					return ln, ln.Close()
				},
				runTUI: func(ctx context.Context, _ tui.Client, _ tui.Options) error {
					<-ctx.Done()
					return ctx.Err()
				},
			}
			var stderr bytes.Buffer
			sigCh := make(chan os.Signal, 1)
			done := make(chan int, 1)
			args := []string{"-server", "127.0.0.1:1", "-socks", "127.0.0.1:0", "-psk", "test-client-psk", "-insecure", "-tui", mode}
			go func() { done <- runClientWithDeps(args, io.Discard, &stderr, sigCh, deps) }()
			select {
			case code := <-done:
				if code != 1 || !strings.Contains(stderr.String(), "SOCKS5 listener failed") {
					t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
				}
			case <-time.After(5 * time.Second):
				sigCh <- os.Interrupt
				<-done
				t.Fatal("client did not exit without an OS signal")
			}
		})
	}
}

func TestClientCLIFailClosedAndFlags(t *testing.T) {
	const p1 = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	const p2Upper = "2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824"
	const p2Canonical = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"

	// Fail closed when neither -pin nor -insecure is passed.
	if _, err := parseClientArgs([]string{"-server", "127.0.0.1:3389", "-psk", "test-psk"}, io.Discard); err == nil {
		t.Fatal("expected fail-closed error when neither -pin nor -insecure is provided")
	}

	// Fail closed when neither PSK nor connection link is provided.
	t.Setenv("RDP_BROKER_PSK", "")
	t.Setenv("RDP_BROKER_LINK", "")
	if _, err := parseClientArgs([]string{"-server", "127.0.0.1:3389", "-insecure"}, io.Discard); err == nil {
		t.Fatal("expected fail-closed error when PSK and link are omitted")
	}
	var noPSKOut, noPSKErr bytes.Buffer
	if code := runClient([]string{"-server", "127.0.0.1:3389", "-insecure", "-tui=off"}, &noPSKOut, &noPSKErr, nil); code != 1 {
		t.Fatalf("runClient without PSK/link exited %d, want 1", code)
	}

	// Invalid -pin fails loudly, even when -insecure is also set.
	if _, err := parseClientArgs([]string{"-pin", "bad-pin", "-psk", "test-psk"}, io.Discard); err == nil {
		t.Fatal("expected error on invalid -pin")
	}
	if _, err := parseClientArgs([]string{"-pin", p1 + ",,", "-insecure", "-psk", "test-psk"}, io.Discard); err == nil {
		t.Fatal("expected error on malformed CSV -pin even with -insecure")
	}

	// Single pin.
	cfg, err := parseClientArgs([]string{"-pin", p1, "-psk", "test-psk"}, io.Discard)
	if err != nil {
		t.Fatalf("single -pin failed: %v", err)
	}
	if cfg.Insecure || len(cfg.CertPins) != 1 || cfg.CertPins[0].String() != p1 {
		t.Fatalf("unexpected single-pin config: %+v", cfg)
	}

	// Comma-separated multi-pin with mixed prefix/casing.
	cfg, err = parseClientArgs([]string{"-pin", p1 + ", " + p2Upper, "-psk", "test-psk"}, io.Discard)
	if err != nil {
		t.Fatalf("multi -pin failed: %v", err)
	}
	if len(cfg.CertPins) != 2 || cfg.CertPins[0].String() != p1 || cfg.CertPins[1].String() != p2Canonical {
		t.Fatalf("unexpected multi-pin config: %+v", cfg)
	}

	// Explicit -insecure override.
	cfg, err = parseClientArgs([]string{"-insecure", "-psk", "test-psk"}, io.Discard)
	if err != nil {
		t.Fatalf("-insecure failed: %v", err)
	}
	if !cfg.Insecure || len(cfg.CertPins) != 0 {
		t.Fatalf("unexpected -insecure config: %+v", cfg)
	}
}

func TestClientCLIPSKPrecedenceAndErrors(t *testing.T) {
	t.Run("missing_psk_fails_closed", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "")
		t.Setenv("RDP_BROKER_LINK", "")
		if _, err := parseClientArgs([]string{"-insecure"}, io.Discard); err == nil {
			t.Fatal("expected error when -psk, -psk-file, and RDP_BROKER_PSK are omitted")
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
		if err := securefile.WriteOwnerOnlyFile(pskPath, []byte("file-client-psk\n")); err != nil {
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
		if err := securefile.WriteOwnerOnlyFile(emptyPath, []byte("\r\n")); err != nil {
			t.Fatal(err)
		}
		if _, err := parseClientArgs([]string{"-insecure", "-psk-file", emptyPath}, io.Discard); err == nil {
			t.Fatal("expected error for empty -psk-file")
		}
	})
}

func TestClientCLILogLevelFlag(t *testing.T) {
	cfg, err := parseClientArgs([]string{"-insecure", "-psk", "log-test-psk"}, io.Discard)
	if err != nil {
		t.Fatalf("default -log-level failed: %v", err)
	}
	if cfg.LogLevel != "info" {
		t.Fatalf("default LogLevel = %q, want info", cfg.LogLevel)
	}

	cfg, err = parseClientArgs([]string{"-insecure", "-psk", "log-test-psk", "-log-level", "DEBUG"}, io.Discard)
	if err != nil {
		t.Fatalf("-log-level DEBUG failed: %v", err)
	}
	if cfg.LogLevel != "debug" {
		t.Fatalf("LogLevel = %q, want debug", cfg.LogLevel)
	}

	for _, bad := range []string{"", "warn", "trace", "error", "verbose"} {
		if _, err := parseClientArgs([]string{"-insecure", "-psk", "log-test-psk", "-log-level", bad}, io.Discard); err == nil {
			t.Fatalf("expected error for invalid -log-level %q", bad)
		}
	}
}

func TestClientCLIDiagOutFlag(t *testing.T) {
	diagPath := filepath.Join(t.TempDir(), "bundle.json")
	opts, err := parseClientCLI([]string{"-insecure", "-psk", "diag-test-psk", "-diag-out", diagPath}, io.Discard)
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

	opts, err := parseClientCLI([]string{"-insecure", "-psk", "tui-test-psk"}, io.Discard)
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
		opts, err := parseClientCLI([]string{"-insecure", "-psk", "tui-test-psk", "-tui", tc.raw}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientCLI(-tui %q) failed: %v", tc.raw, err)
		}
		if opts.TUIMode != tc.want {
			t.Fatalf("-tui %q -> %q, want %q", tc.raw, opts.TUIMode, tc.want)
		}
	}

	for _, bad := range []string{"", "yes", "true", "gui"} {
		if _, err := parseClientCLI([]string{"-insecure", "-psk", "tui-test-psk", "-tui", bad}, io.Discard); err == nil {
			t.Fatalf("expected error for invalid -tui %q", bad)
		}
	}
}

func TestClientCLINonTTYAutoFallbackAndOnDispatch(t *testing.T) {
	t.Run("auto_non_tty_falls_back_to_plain_logs", func(t *testing.T) {
		tuiCalled := false
		deps := clientRunnerDeps{
			runTUI: func(context.Context, tui.Client, tui.Options) error {
				tuiCalled = true
				return nil
			},
		}

		sigCh := make(chan os.Signal, 1)
		go func() {
			time.Sleep(80 * time.Millisecond)
			sigCh <- os.Interrupt
		}()

		var stdout, stderr bytes.Buffer
		code := runClientWithDeps([]string{
			"-server", "127.0.0.1:1",
			"-socks", "127.0.0.1:0",
			"-insecure",
			"-psk", "tui-test-psk",
			"-tui=auto",
		}, &stdout, &stderr, sigCh, deps)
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
		deps := clientRunnerDeps{
			runTUI: func(context.Context, tui.Client, tui.Options) error {
				tuiCalled = true
				return nil
			},
		}

		sigCh := make(chan os.Signal, 1)
		go func() {
			time.Sleep(80 * time.Millisecond)
			sigCh <- os.Interrupt
		}()

		var stdout, stderr bytes.Buffer
		code := runClientWithDeps([]string{
			"-server", "127.0.0.1:1",
			"-socks", "127.0.0.1:0",
			"-insecure",
			"-psk", "tui-test-psk",
			"-tui=off",
		}, &stdout, &stderr, sigCh, deps)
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
		deps := clientRunnerDeps{
			runTUI: func(_ context.Context, c tui.Client, _ tui.Options) error {
				tuiCalled = true
				if c == nil || c.LogStore() == nil {
					t.Fatal("expected non-nil client and LogStore")
				}
				return nil
			},
		}

		var stdout, stderr bytes.Buffer
		code := runClientWithDeps([]string{
			"-server", "127.0.0.1:1",
			"-socks", "127.0.0.1:0",
			"-insecure",
			"-psk", "tui-test-psk",
			"-tui=on",
		}, &stdout, &stderr, nil, deps)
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
		if err := securefile.WriteOwnerOnlyFile(linkPath, []byte(fileLink+"\n")); err != nil {
			t.Fatal(err)
		}
		opts, err = parseClientCLI([]string{"-link", flagLink, "-link-file", linkPath}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientCLI(-link-file): %v", err)
		}
		if opts.LinkFromCLIFlag || opts.Config.ServerAddr != "192.0.2.30:5555" || string(opts.Config.PSK) != "file-secret-key" {
			t.Fatalf("unexpected -link-file opts: %+v", opts)
		}

		badLinkPath := filepath.Join(t.TempDir(), "insecure.link")
		if err := os.WriteFile(badLinkPath, []byte(fileLink+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		checkPerms := true
		if runtime.GOOS != "windows" {
			if err := os.Chmod(badLinkPath, 0o644); err != nil {
				t.Fatal(err)
			}
			if info, err := os.Stat(badLinkPath); err != nil || info.Mode().Perm()&0o077 == 0 {
				checkPerms = false
			}
		}
		if checkPerms {
			if _, err := parseClientCLI([]string{"-link-file", badLinkPath}, io.Discard); !errors.Is(err, securefile.ErrInsecurePermissions) {
				t.Fatalf("parseClientCLI(insecure -link-file) err = %v, want ErrInsecurePermissions", err)
			}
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
		"-psk", "speed-test-psk",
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

func TestClientCLIVersionFlag(t *testing.T) {
	t.Run("default_dev_metadata_without_pin_or_insecure", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runClient([]string{"-version"}, &stdout, &stderr, nil)
		if code != 0 {
			t.Fatalf("runClient(-version) exit = %d, want 0; stderr=%s", code, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("expected empty stderr, got %q", stderr.String())
		}
		out := strings.TrimSpace(stdout.String())
		want := "rdp-broker-client dev (commit unknown, built unknown)"
		if out != want {
			t.Fatalf("stdout = %q, want %q", out, want)
		}
	})

	t.Run("injected_metadata", func(t *testing.T) {
		origV, origC, origD := version.Version, version.Commit, version.BuildDate
		t.Cleanup(func() {
			version.Version = origV
			version.Commit = origC
			version.BuildDate = origD
		})
		version.Version = "v1.4.2"
		version.Commit = "deadbeef1234"
		version.BuildDate = "2026-12-01T20:15:00Z"

		var stdout, stderr bytes.Buffer
		code := runClient([]string{"-version"}, &stdout, &stderr, nil)
		if code != 0 {
			t.Fatalf("runClient(-version) exit = %d, want 0; stderr=%s", code, stderr.String())
		}
		out := strings.TrimSpace(stdout.String())
		want := "rdp-broker-client v1.4.2 (commit deadbeef1234, built 2026-12-01T20:15:00Z)"
		if out != want {
			t.Fatalf("stdout = %q, want %q", out, want)
		}
	})
}

func TestClientCLIDaemonAndStopFlagValidation(t *testing.T) {
	t.Run("daemon_defaults_and_token_precedence", func(t *testing.T) {
		t.Setenv("RDP_BROKER_ADMIN_TOKEN", "")
		wantState, err := adminapi.DefaultStatePath(adminapi.ClientStateFile)
		if err != nil {
			t.Fatalf("DefaultStatePath: %v", err)
		}

		opts, err := parseClientCLI([]string{"-insecure", "-psk", "daemon-test-psk", "-daemon"}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientCLI(-daemon): %v", err)
		}
		if !opts.Daemon || opts.Stop {
			t.Fatalf("unexpected mode flags: Daemon=%v Stop=%v", opts.Daemon, opts.Stop)
		}
		if opts.Config.AdminAddr != "127.0.0.1:0" {
			t.Fatalf("default daemon AdminAddr = %q, want 127.0.0.1:0", opts.Config.AdminAddr)
		}
		if opts.Config.StateFile != wantState {
			t.Fatalf("default daemon StateFile = %q, want %q", opts.Config.StateFile, wantState)
		}

		if _, err := parseClientCLI([]string{"-insecure", "-psk", "daemon-test-psk", "-daemon", "-state-file="}, io.Discard); err == nil {
			t.Fatal("local TLS credentials require a protected state destination")
		}

		// Admin token precedence: -admin-token-file > -admin-token > RDP_BROKER_ADMIN_TOKEN.
		t.Setenv("RDP_BROKER_ADMIN_TOKEN", "env-admin-tok")
		optsEnv, err := parseClientCLI([]string{"-insecure", "-psk", "daemon-test-psk", "-daemon"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if optsEnv.Config.AdminToken != "env-admin-tok" {
			t.Fatalf("env AdminToken = %q, want env-admin-tok", optsEnv.Config.AdminToken)
		}

		optsFlag, err := parseClientCLI([]string{"-insecure", "-psk", "daemon-test-psk", "-daemon", "-admin-token", "flag-admin-tok"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if optsFlag.Config.AdminToken != "flag-admin-tok" {
			t.Fatalf("flag AdminToken = %q, want flag-admin-tok", optsFlag.Config.AdminToken)
		}

		tokPath := filepath.Join(t.TempDir(), "admin.tok")
		if err := securefile.WriteOwnerOnlyFile(tokPath, []byte("file-admin-tok\n")); err != nil {
			t.Fatal(err)
		}
		optsFile, err := parseClientCLI([]string{"-insecure", "-psk", "daemon-test-psk", "-daemon", "-admin-token", "flag-admin-tok", "-admin-token-file", tokPath}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if optsFile.Config.AdminToken != "file-admin-tok" {
			t.Fatalf("file AdminToken = %q, want file-admin-tok", optsFile.Config.AdminToken)
		}

		if _, err := parseClientCLI([]string{"-insecure", "-daemon", "-admin-token-file", filepath.Join(t.TempDir(), "missing.tok")}, io.Discard); err == nil {
			t.Fatal("expected error on missing -admin-token-file")
		}
	})

	t.Run("stop_requires_no_link_or_pin_and_sets_default_state", func(t *testing.T) {
		t.Setenv("RDP_BROKER_LINK", "")
		t.Setenv("RDP_BROKER_PSK", "")
		wantState, err := adminapi.DefaultStatePath(adminapi.ClientStateFile)
		if err != nil {
			t.Fatalf("DefaultStatePath: %v", err)
		}
		opts, err := parseClientCLI([]string{"-stop"}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientCLI(-stop) without -pin/-insecure/-link failed: %v", err)
		}
		if !opts.Stop || opts.Config.StateFile != wantState {
			t.Fatalf("unexpected -stop opts: %+v", opts)
		}
	})

	t.Run("incompatibilities_rejected", func(t *testing.T) {
		cases := [][]string{
			{"-insecure", "-daemon", "-stop"},
			{"-insecure", "-daemon", "-doctor"},
			{"-insecure", "-daemon", "-speedtest"},
			{"-insecure", "-daemon", "-tui=on"},
			{"-insecure", "-daemon", "-admin="},
			{"-stop", "-doctor"},
			{"-stop", "-speedtest"},
			{"-stop", "-tui=on"},
			{"-stop", "-state-file="},
			{"-stop", "-admin", "127.0.0.1:9090"},
		}
		for _, args := range cases {
			if _, err := parseClientCLI(args, io.Discard); err == nil {
				t.Fatalf("parseClientCLI(%v) succeeded, want incompatibility error", args)
			}
		}
	})
}

func TestClientCLIDaemonLifecycleAndStopCommand(t *testing.T) {
	deps := clientRunnerDeps{
		runTUI: func(context.Context, tui.Client, tui.Options) error {
			t.Fatal("runTUI must never be called in -daemon mode")
			return nil
		},
	}

	t.Run("daemon_starts_serves_admin_and_stop_shuts_down", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "run", adminapi.ClientStateFile)
		sigCh := make(chan os.Signal, 1)
		doneCh := make(chan int, 1)
		var stdout, stderr bytes.Buffer
		go func() {
			doneCh <- runClientWithDeps([]string{
				"-daemon",
				"-server", "127.0.0.1:1",
				"-socks", "127.0.0.1:0",
				"-insecure",
				"-psk", "cli-daemon-secret-psk",
				"-state-file", statePath,
			}, &stdout, &stderr, sigCh, deps)
		}()

		var st adminapi.RuntimeState
		deadline := time.Now().Add(3 * time.Second)
		for {
			var err error
			st, err = adminapi.ReadRuntimeState(statePath)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				sigCh <- os.Interrupt
				<-doneCh
				t.Fatalf("timed out waiting for daemon state file %q (stderr=%s): %v", statePath, stderr.String(), err)
			}
			time.Sleep(20 * time.Millisecond)
		}

		if st.PID != os.Getpid() || st.AdminAddr == "" || st.SOCKSAddr == "" || len(st.Token) != 64 {
			sigCh <- os.Interrupt
			<-doneCh
			t.Fatalf("unexpected daemon RuntimeState: %+v", st)
		}

		req, _ := http.NewRequest(http.MethodGet, "https://"+st.AdminAddr+"/api/v1/status", nil)
		req.Header.Set("Authorization", "Bearer "+st.Token)
		resp, err := testutil.AdminTLSClient(t, statePath).Do(req)
		if err != nil {
			sigCh <- os.Interrupt
			<-doneCh
			t.Fatalf("GET /api/v1/status: %v", err)
		}
		statusRaw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			sigCh <- os.Interrupt
			<-doneCh
			t.Fatalf("GET /api/v1/status = %d; body=%s", resp.StatusCode, string(statusRaw))
		}
		if strings.Contains(string(statusRaw), "cli-daemon-secret-psk") {
			sigCh <- os.Interrupt
			<-doneCh
			t.Fatalf("status leaked PSK: %s", string(statusRaw))
		}

		// Execute -stop against the running daemon.
		var stopOut, stopErr bytes.Buffer
		stopCode := runClient([]string{"-stop", "-state-file", statePath}, &stopOut, &stopErr, nil)
		if stopCode != 0 {
			sigCh <- os.Interrupt
			<-doneCh
			t.Fatalf("runClient(-stop) = %d, want 0; stderr=%s", stopCode, stopErr.String())
		}
		if !strings.Contains(stopOut.String(), "stopped") {
			t.Fatalf("expected stop confirmation on stdout, got %q", stopOut.String())
		}

		select {
		case daemonCode := <-doneCh:
			if daemonCode != 0 {
				t.Fatalf("daemon exited with %d, want 0; stderr=%s", daemonCode, stderr.String())
			}
		case <-time.After(3 * time.Second):
			sigCh <- os.Interrupt
			t.Fatal("daemon did not exit after -stop")
		}

		if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("statePath still exists after -stop: %v", err)
		}
		if strings.Contains(stderr.String(), "cli-daemon-secret-psk") || strings.Contains(stderr.String(), st.Token) {
			t.Fatalf("daemon stderr leaked secrets:\n%s", stderr.String())
		}

		// Calling -stop when no daemon is running must fail non-zero with a clear message.
		var stopOut2, stopErr2 bytes.Buffer
		stopCode2 := runClient([]string{"-stop", "-state-file", statePath}, &stopOut2, &stopErr2, nil)
		if stopCode2 == 0 {
			t.Fatal("expected non-zero exit for -stop when no daemon is running")
		}
		if !strings.Contains(strings.ToLower(stopErr2.String()), "no running") {
			t.Fatalf("expected clear 'no running' error on stderr, got %q", stopErr2.String())
		}
	})

	t.Run("daemon_rejects_duplicate_live_owner_and_exits_on_signal", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "dup", adminapi.ClientStateFile)
		liveCmd := exec.Command(os.Args[0], "-test.run=^TestClientCLIHelperProcess$")
		liveCmd.Env = append(os.Environ(), "RDP_BROKER_CLIENT_CLI_HELPER=1")
		stdinPipe, err := liveCmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := liveCmd.Start(); err != nil {
			t.Fatalf("start helper child: %v", err)
		}
		stopChild := func() {
			_ = stdinPipe.Close()
			_ = liveCmd.Wait()
		}
		defer stopChild()

		liveLease, err := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
			PID:       liveCmd.Process.Pid,
			AdminAddr: "127.0.0.1:19992",
			Token:     "live-owner-token",
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = liveLease.Release() }()

		var stdout, stderr bytes.Buffer
		code := runClient([]string{
			"-daemon",
			"-server", "127.0.0.1:1",
			"-socks", "127.0.0.1:0",
			"-insecure",
			"-psk", "daemon-test-psk",
			"-state-file", statePath,
		}, &stdout, &stderr, nil)
		if code == 0 {
			t.Fatal("expected duplicate -daemon to exit non-zero when live owner holds state file")
		}
		if !strings.Contains(stderr.String(), "already") {
			t.Fatalf("expected already-running error on stderr, got %q", stderr.String())
		}

		// Release live lease after child stops, then start daemon and stop via signal.
		_ = liveLease.Release()
		stopChild()
		sigCh := make(chan os.Signal, 1)
		doneCh := make(chan int, 1)
		stdout.Reset()
		stderr.Reset()
		go func() {
			doneCh <- runClient([]string{
				"-daemon",
				"-server", "127.0.0.1:1",
				"-socks", "127.0.0.1:0",
				"-insecure",
				"-psk", "daemon-test-psk",
				"-state-file", statePath,
			}, &stdout, &stderr, sigCh)
		}()

		deadline := time.Now().Add(3 * time.Second)
		for {
			st, err := adminapi.ReadRuntimeState(statePath)
			if err == nil && st.PID == os.Getpid() {
				break
			}
			if time.Now().After(deadline) {
				sigCh <- os.Interrupt
				<-doneCh
				t.Fatalf("timed out waiting for daemon takeover of stale state: %s", stderr.String())
			}
			time.Sleep(20 * time.Millisecond)
		}
		sigCh <- os.Interrupt
		if code := <-doneCh; code != 0 {
			t.Fatalf("daemon signal exit = %d, want 0; stderr=%s", code, stderr.String())
		}
		if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("statePath still exists after SIGINT: %v", err)
		}
	})
}

func TestClientCLIHelperProcess(t *testing.T) {
	if os.Getenv("RDP_BROKER_CLIENT_CLI_HELPER") != "1" {
		return
	}
	var buf [1]byte
	_, _ = os.Stdin.Read(buf[:])
	os.Exit(0)
}
func TestClientCLIUpdateFlag(t *testing.T) {
	isolateUpdateHome(t)
	t.Run("parses_without_pin_or_link_and_rejects_invalid_combos", func(t *testing.T) {
		bareOpts, err := parseClientCLI([]string{"-update"}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientCLI(-update): %v", err)
		}
		if !bareOpts.Update || bareOpts.UpdateSOCKSAddr != "" {
			t.Fatalf("bare -update opts = %+v, want Update=true UpdateSOCKSAddr=\"\"", bareOpts)
		}

		opts, err := parseClientCLI([]string{"-update", "-socks", "127.0.0.1:1088"}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientCLI(-update -socks): %v", err)
		}
		if !opts.Update || opts.UpdateSOCKSAddr != "127.0.0.1:1088" {
			t.Fatalf("unexpected opts: %+v", opts)
		}

		for _, bad := range [][]string{
			{"-update", "-doctor"},
			{"-update", "-speedtest"},
		} {
			if _, err := parseClientCLI(bad, io.Discard); err == nil {
				t.Fatalf("parseClientCLI(%v) succeeded, want error", bad)
			}
		}
	})

	t.Run("bare_update_uses_empty_socks_for_direct_fallback", func(t *testing.T) {
		gotSOCKS := "sentinel"
		deps := clientRunnerDeps{
			updateService: noUpdateService,
			runUpdater: func(ctx context.Context, opts updater.Options, stdout io.Writer, restartHint string) error {
				gotSOCKS = opts.SOCKSAddr
				return nil
			},
		}

		var stdout, stderr bytes.Buffer
		code := runClientWithDeps([]string{"-update"}, &stdout, &stderr, nil, deps)
		if code != 0 {
			t.Fatalf("runClient(-update) exit = %d, want 0; stderr=%s", code, stderr.String())
		}
		if gotSOCKS != "" {
			t.Fatalf("bare -update passed SOCKSAddr=%q, want empty string", gotSOCKS)
		}
	})

	t.Run("executes_update_and_prints_outcome", func(t *testing.T) {
		var gotSOCKS string
		deps := clientRunnerDeps{
			runUpdater: func(ctx context.Context, opts updater.Options, stdout io.Writer, restartHint string) error {
				gotSOCKS = opts.SOCKSAddr
				_, _ = io.WriteString(stdout, "Updated rdp-broker-client from v1.0.0 to v1.2.0 (/usr/local/bin/rdp-broker-client).\n")
				return nil
			},
		}

		var stdout, stderr bytes.Buffer
		code := runClientWithDeps([]string{"-update", "-socks", "127.0.0.1:1099"}, &stdout, &stderr, nil, deps)
		if code != 0 {
			t.Fatalf("runClient(-update) exit = %d, want 0; stderr=%s", code, stderr.String())
		}
		if gotSOCKS != "127.0.0.1:1099" {
			t.Fatalf("UpdateSOCKSAddr = %q, want 127.0.0.1:1099", gotSOCKS)
		}
		if !strings.Contains(stdout.String(), "Updated rdp-broker-client from v1.0.0 to v1.2.0") {
			t.Fatalf("unexpected stdout:\n%s", stdout.String())
		}
	})

	t.Run("returns_nonzero_on_update_error", func(t *testing.T) {
		deps := clientRunnerDeps{
			updateService: noUpdateService,
			runUpdater: func(ctx context.Context, opts updater.Options, stdout io.Writer, restartHint string) error {
				return errors.New("checksum mismatch")
			},
		}

		var stdout, stderr bytes.Buffer
		code := runClientWithDeps([]string{"-update"}, &stdout, &stderr, nil, deps)
		if code != 1 {
			t.Fatalf("runClient(-update) exit = %d, want 1", code)
		}
		if !strings.Contains(stderr.String(), "checksum mismatch") {
			t.Fatalf("expected error on stderr, got %q", stderr.String())
		}
	})
}

func TestClientCLIAttachFlagsAndErrors(t *testing.T) {
	t.Run("zero_flag_attach_uses_default_state_file", func(t *testing.T) {
		t.Setenv("RDP_BROKER_LINK", "")
		t.Setenv("RDP_BROKER_PSK", "")
		t.Setenv("RDP_BROKER_ADMIN_TOKEN", "")
		wantState, err := adminapi.DefaultStatePath(adminapi.ClientStateFile)
		if err != nil {
			t.Fatalf("DefaultStatePath: %v", err)
		}
		opts, err := parseClientCLI([]string{"-attach"}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientCLI(-attach) failed: %v", err)
		}
		if !opts.Attach || opts.Config.StateFile != wantState || opts.Config.AdminAddr != "" {
			t.Fatalf("unexpected -attach opts: %+v", opts)
		}
	})

	t.Run("explicit_admin_and_token_sources_supported", func(t *testing.T) {
		t.Setenv("RDP_BROKER_ADMIN_TOKEN", "env-attach-tok")
		optsEnv, err := parseClientCLI([]string{"-attach", "-admin", "127.0.0.1:9191"}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientCLI(-attach env token): %v", err)
		}
		if !optsEnv.Attach || optsEnv.Config.AdminAddr != "127.0.0.1:9191" || optsEnv.Config.AdminToken != "env-attach-tok" {
			t.Fatalf("unexpected env opts: %+v", optsEnv)
		}

		tokPath := filepath.Join(t.TempDir(), "attach.tok")
		if err := securefile.WriteOwnerOnlyFile(tokPath, []byte("file-attach-tok\n")); err != nil {
			t.Fatal(err)
		}
		optsFile, err := parseClientCLI([]string{"-attach", "-admin", "127.0.0.1:9191", "-admin-token-file", tokPath}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientCLI(-attach token-file): %v", err)
		}
		if optsFile.Config.AdminToken != "file-attach-tok" {
			t.Fatalf("AdminToken = %q, want file-attach-tok", optsFile.Config.AdminToken)
		}

		optsFlag, err := parseClientCLI([]string{"-attach", "-admin", "127.0.0.1:9191", "-admin-token", "flag-attach-tok"}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientCLI(-attach -admin-token): %v", err)
		}
		if optsFlag.Config.AdminToken != "flag-attach-tok" {
			t.Fatalf("AdminToken = %q, want flag-attach-tok", optsFlag.Config.AdminToken)
		}
	})

	t.Run("incompatible_flags_rejected", func(t *testing.T) {
		t.Setenv("RDP_BROKER_ADMIN_TOKEN", "")
		cases := [][]string{
			{"-attach", "-daemon", "-insecure"},
			{"-attach", "-stop"},
			{"-attach", "-doctor", "-insecure"},
			{"-attach", "-speedtest", "-insecure"},
			{"-attach", "-update"},
			{"-attach", "-link", "rdpbroker://foo"},
			{"-attach", "-psk", "secret"},
			{"-attach", "-tui=off"},
			{"-attach", "-state-file="},
			{"-attach", "-admin", "127.0.0.1:9191"},
		}
		for _, args := range cases {
			if _, err := parseClientCLI(args, io.Discard); err == nil {
				t.Fatalf("parseClientCLI(%v) succeeded, want error", args)
			}
		}
	})
}

func TestClientCLIAttachSessionLifecycle(t *testing.T) {
	t.Run("missing_state_file_fails_clearly", func(t *testing.T) {
		deps := clientRunnerDeps{
			runTUI: func(context.Context, tui.Client, tui.Options) error {
				t.Fatal("runTUI must not be called when daemon state file is missing")
				return nil
			},
		}
		missingState := filepath.Join(t.TempDir(), "missing", adminapi.ClientStateFile)
		var stdout, stderr bytes.Buffer
		code := runClientWithDeps([]string{"-attach", "-state-file", missingState}, &stdout, &stderr, nil, deps)
		if code == 0 {
			t.Fatal("expected non-zero exit when state file is missing")
		}
		if !strings.Contains(strings.ToLower(stderr.String()), "no running") {
			t.Fatalf("expected clear 'no running' error on stderr, got %q", stderr.String())
		}
	})

	t.Run("state_file_discovery_and_explicit_admin_attach_and_detach", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "run", adminapi.ClientStateFile)
		sigCh := make(chan os.Signal, 1)
		daemonDone := make(chan int, 1)
		var dOut, dErr bytes.Buffer

		go func() {
			daemonDone <- runClient([]string{
				"-daemon",
				"-server", "127.0.0.1:1",
				"-socks", "127.0.0.1:0",
				"-insecure",
				"-psk", "attach-daemon-psk",
				"-state-file", statePath,
			}, &dOut, &dErr, sigCh)
		}()

		var st adminapi.RuntimeState
		deadline := time.Now().Add(3 * time.Second)
		for {
			var err error
			st, err = adminapi.ReadRuntimeState(statePath)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				sigCh <- os.Interrupt
				<-daemonDone
				t.Fatalf("timed out waiting for daemon state file: %v (stderr=%s)", err, dErr.String())
			}
			time.Sleep(20 * time.Millisecond)
		}
		defer func() {
			sigCh <- os.Interrupt
			<-daemonDone
		}()

		var attachCount int
		deps := clientRunnerDeps{
			runTUI: func(_ context.Context, c tui.Client, opts tui.Options) error {
				attachCount++
				if !c.AttachMode() {
					t.Fatal("expected c.AttachMode()=true")
				}
				if opts.Version != version.Version {
					t.Fatalf("Version = %q, want %q", opts.Version, version.Version)
				}
				snap := c.Snapshot()
				if snap.SOCKSAddr != st.SOCKSAddr {
					t.Fatalf("attached Snapshot SOCKSAddr = %q, want %q", snap.SOCKSAddr, st.SOCKSAddr)
				}
				return nil
			},
		}

		// Attach via -state-file discovery.
		var aOut, aErr bytes.Buffer
		if code := runClientWithDeps([]string{"-attach", "-state-file", statePath}, &aOut, &aErr, nil, deps); code != 0 {
			t.Fatalf("runClient(-attach -state-file) = %d, want 0; stderr=%s", code, aErr.String())
		}

		// Attach via explicit -admin and -admin-token override.
		aOut.Reset()
		aErr.Reset()
		if code := runClientWithDeps([]string{"-attach", "-admin", st.AdminAddr, "-admin-token", st.Token, "-state-file", statePath}, &aOut, &aErr, nil, deps); code != 0 {
			t.Fatalf("runClient(-attach -admin) = %d, want 0; stderr=%s", code, aErr.String())
		}
		if attachCount != 2 {
			t.Fatalf("attachCount = %d, want 2", attachCount)
		}

		// Daemon must still be alive with state file intact after detaching twice.
		if _, err := os.Stat(statePath); err != nil {
			t.Fatalf("expected daemon state file to remain after detach: %v", err)
		}
	})

	t.Run("initial_attach_error_redacts_token_and_sanitizes_terminal_escapes", func(t *testing.T) {
		const secret = "attach-init-secret-tok"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "denied \x1b[31m\x1b]52;c;evil\x07 tok="+secret, http.StatusUnauthorized)
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		code := runClient([]string{
			"-attach",
			"-state-file=",
			"-admin", strings.TrimPrefix(srv.URL, "http://"),
			"-admin-token", secret,
		}, &stdout, &stderr, nil)
		if code == 0 {
			t.Fatal("expected non-zero exit on initial attach 401")
		}
		errText := stderr.String()
		if strings.Contains(errText, secret) {
			t.Fatalf("initial attach error leaked admin token: %q", errText)
		}
		for _, esc := range []string{"\x1b[31m", "\x1b]52", "\x07"} {
			if strings.Contains(errText, esc) {
				t.Fatalf("initial attach error contained raw terminal escape %q: %q", esc, errText)
			}
		}
	})
}

func TestClientCLINoUpdateCheckAndHeadlessZeroRequests(t *testing.T) {
	origVer := version.Version
	version.Version = "v1.0.0"
	t.Cleanup(func() { version.Version = origVer })

	t.Run("parses_no_update_check_foreground_and_attach", func(t *testing.T) {
		fg, err := parseClientCLI([]string{"-insecure", "-psk", "no-update-psk", "-no-update-check"}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientCLI foreground: %v", err)
		}
		if !fg.NoUpdateCheck {
			t.Fatal("expected foreground NoUpdateCheck=true")
		}

		att, err := parseClientCLI([]string{"-attach", "-state-file", filepath.Join(t.TempDir(), "s.json"), "-no-update-check"}, io.Discard)
		if err != nil {
			t.Fatalf("parseClientCLI attach: %v", err)
		}
		if !att.NoUpdateCheck {
			t.Fatal("expected attach NoUpdateCheck=true")
		}
	})

	t.Run("passes_no_update_check_to_runTUI_foreground_and_attach", func(t *testing.T) {
		var seen []bool
		deps := clientRunnerDeps{
			runTUI: func(_ context.Context, _ tui.Client, opts tui.Options) error {
				seen = append(seen, opts.NoUpdateCheck)
				return nil
			},
		}

		var stdout, stderr bytes.Buffer
		if code := runClientWithDeps([]string{
			"-server", "127.0.0.1:1",
			"-socks", "127.0.0.1:0",
			"-insecure",
			"-psk", "no-update-psk",
			"-tui=on",
			"-no-update-check",
		}, &stdout, &stderr, nil, deps); code != 0 {
			t.Fatalf("foreground runClient exit=%d stderr=%s", code, stderr.String())
		}

		// Start a daemon so -attach connects cleanly.
		statePath := filepath.Join(t.TempDir(), "run", adminapi.ClientStateFile)
		sigCh := make(chan os.Signal, 1)
		daemonDone := make(chan int, 1)
		var dOut, dErr bytes.Buffer
		go func() {
			daemonDone <- runClient([]string{
				"-daemon",
				"-server", "127.0.0.1:1",
				"-socks", "127.0.0.1:0",
				"-insecure",
				"-psk", "attach-daemon-psk",
				"-state-file", statePath,
			}, &dOut, &dErr, sigCh)
		}()
		deadline := time.Now().Add(3 * time.Second)
		for {
			if _, err := adminapi.ReadRuntimeState(statePath); err == nil {
				break
			}
			if time.Now().After(deadline) {
				sigCh <- os.Interrupt
				<-daemonDone
				t.Fatalf("timed out waiting for daemon state file")
			}
			time.Sleep(20 * time.Millisecond)
		}
		defer func() {
			sigCh <- os.Interrupt
			<-daemonDone
		}()

		stdout.Reset()
		stderr.Reset()
		if code := runClientWithDeps([]string{
			"-attach",
			"-state-file", statePath,
			"-no-update-check",
		}, &stdout, &stderr, nil, deps); code != 0 {
			t.Fatalf("attach runClient exit=%d stderr=%s", code, stderr.String())
		}

		if len(seen) != 2 || !seen[0] || !seen[1] {
			t.Fatalf("expected NoUpdateCheck=true for foreground and attach, got %v", seen)
		}
	})

	t.Run("headless_modes_make_zero_github_requests", func(t *testing.T) {
		var proxyHits atomic.Int32
		proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			proxyHits.Add(1)
			http.Error(w, "unexpected outbound request", http.StatusForbidden)
		}))
		defer proxySrv.Close()
		t.Setenv("HTTP_PROXY", proxySrv.URL)
		t.Setenv("HTTPS_PROXY", proxySrv.URL)
		t.Setenv("http_proxy", proxySrv.URL)
		t.Setenv("https_proxy", proxySrv.URL)

		deps := clientRunnerDeps{
			runTUI: func(context.Context, tui.Client, tui.Options) error {
				t.Fatal("runTUI must not be called in headless modes")
				return nil
			},
			runUpdater: func(context.Context, updater.Options, io.Writer, string) error {
				t.Fatal("runClientUpdater must not be called in headless modes")
				return nil
			},
		}

		// -tui=off
		{
			sigCh := make(chan os.Signal, 1)
			go func() {
				time.Sleep(80 * time.Millisecond)
				sigCh <- os.Interrupt
			}()
			var stdout, stderr bytes.Buffer
			if code := runClientWithDeps([]string{"-server", "127.0.0.1:1", "-socks", "127.0.0.1:0", "-insecure", "-psk", "headless-psk", "-tui=off"}, &stdout, &stderr, sigCh, deps); code != 0 {
				t.Fatalf("-tui=off exit=%d stderr=%s", code, stderr.String())
			}
		}

		// -daemon
		{
			sigCh := make(chan os.Signal, 1)
			go func() {
				time.Sleep(100 * time.Millisecond)
				sigCh <- os.Interrupt
			}()
			var stdout, stderr bytes.Buffer
			statePath := filepath.Join(t.TempDir(), "daemon.json")
			if code := runClientWithDeps([]string{"-daemon", "-server", "127.0.0.1:1", "-socks", "127.0.0.1:0", "-insecure", "-psk", "headless-psk", "-state-file", statePath}, &stdout, &stderr, sigCh, deps); code != 0 {
				t.Fatalf("-daemon exit=%d stderr=%s", code, stderr.String())
			}
		}

		// -doctor
		{
			var stdout, stderr bytes.Buffer
			_ = runClientWithDeps([]string{"-doctor", "-server", "127.0.0.1:1", "-insecure", "-psk", "headless-psk"}, &stdout, &stderr, nil, deps)
		}

		// -speedtest
		{
			var stdout, stderr bytes.Buffer
			_ = runClientWithDeps([]string{"-speedtest", "-server", "127.0.0.1:1", "-socks", "127.0.0.1:0", "-insecure", "-psk", "headless-psk"}, &stdout, &stderr, nil, deps)
		}

		if proxyHits.Load() != 0 {
			t.Fatalf("headless modes triggered %d unexpected proxy/GitHub requests", proxyHits.Load())
		}
	})
}

func TestClientDaemonShutdownRestartExitCodes(t *testing.T) {
	t.Run("restart_true_exits_RestartExitCode_75", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "run", adminapi.ClientStateFile)
		daemonDone := make(chan int, 1)
		var stdout, stderr bytes.Buffer
		go func() {
			daemonDone <- runClient([]string{
				"-daemon",
				"-server", "127.0.0.1:1",
				"-socks", "127.0.0.1:0",
				"-insecure",
				"-psk", "restart-exit-psk",
				"-state-file", statePath,
			}, &stdout, &stderr, nil)
		}()

		var st adminapi.RuntimeState
		deadline := time.Now().Add(3 * time.Second)
		for {
			var err error
			st, err = adminapi.ReadRuntimeState(statePath)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for daemon state file: %v (stderr=%s)", err, stderr.String())
			}
			time.Sleep(20 * time.Millisecond)
		}
		if st.ExecID == "" || st.ExecID != adminapi.CurrentExecID() {
			t.Fatalf("RuntimeState.ExecID = %q, want %q", st.ExecID, adminapi.CurrentExecID())
		}

		apiClient, err := adminapi.NewClient(adminapi.ClientConfig{
			AdminAddr:      st.AdminAddr,
			ClientIdentity: st.ClientIdentity, CertPin: st.CertPin,
			Token:   st.Token,
			Timeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatalf("adminapi.NewClient: %v", err)
		}
		defer apiClient.Close()

		if err := apiClient.DoJSON(context.Background(), http.MethodPost, "/api/v1/shutdown", map[string]bool{"restart": true}, nil); err != nil {
			t.Fatalf("POST /api/v1/shutdown restart=true: %v", err)
		}

		select {
		case code := <-daemonDone:
			if code != client.RestartExitCode {
				t.Fatalf("runClient(-daemon) after restart=true exited %d, want %d", code, client.RestartExitCode)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("daemon did not exit after restart=true shutdown")
		}
	})

	t.Run("restart_false_exits_0", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "run", adminapi.ClientStateFile)
		daemonDone := make(chan int, 1)
		var stdout, stderr bytes.Buffer
		go func() {
			daemonDone <- runClient([]string{
				"-daemon",
				"-server", "127.0.0.1:1",
				"-socks", "127.0.0.1:0",
				"-insecure",
				"-psk", "stop-exit-psk",
				"-state-file", statePath,
			}, &stdout, &stderr, nil)
		}()

		var st adminapi.RuntimeState
		deadline := time.Now().Add(3 * time.Second)
		for {
			var err error
			st, err = adminapi.ReadRuntimeState(statePath)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for daemon state file: %v (stderr=%s)", err, stderr.String())
			}
			time.Sleep(20 * time.Millisecond)
		}

		apiClient, err := adminapi.NewClient(adminapi.ClientConfig{
			AdminAddr:      st.AdminAddr,
			ClientIdentity: st.ClientIdentity, CertPin: st.CertPin,
			Token:   st.Token,
			Timeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatalf("adminapi.NewClient: %v", err)
		}
		defer apiClient.Close()

		if err := apiClient.DoJSON(context.Background(), http.MethodPost, "/api/v1/shutdown", map[string]bool{"restart": false}, nil); err != nil {
			t.Fatalf("POST /api/v1/shutdown restart=false: %v", err)
		}

		select {
		case code := <-daemonDone:
			if code != 0 {
				t.Fatalf("runClient(-daemon) after restart=false exited %d, want 0", code)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("daemon did not exit after restart=false shutdown")
		}
	})
}

func TestClientCLINonLoopbackSOCKSRequiresOptIn(t *testing.T) {
	for _, bad := range [][]string{
		{"-server", "127.0.0.1:3389", "-socks", "", "-psk", "test-psk", "-insecure"},
		{"-server", "127.0.0.1:3389", "-socks", "", "-socks-allow-non-loopback", "-psk", "test-psk", "-insecure"},
		{"-server", "127.0.0.1:3389", "-socks", ":0", "-psk", "test-psk", "-insecure"},
		{"-server", "127.0.0.1:3389", "-socks", "0.0.0.0:1080", "-psk", "test-psk", "-insecure"},
	} {
		if _, err := parseClientArgs(bad, io.Discard); err == nil {
			t.Fatalf("expected parseClientArgs(%v) to fail closed", bad)
		}
	}

	cfg, err := parseClientArgs([]string{
		"-server", "127.0.0.1:3389",
		"-socks", "0.0.0.0:1080",
		"-socks-allow-non-loopback",
		"-psk", "test-psk",
		"-insecure",
	}, io.Discard)
	if err != nil {
		t.Fatalf("parseClientArgs with -socks-allow-non-loopback: %v", err)
	}
	if !cfg.AllowNonLoopbackSOCKS {
		t.Fatal("expected AllowNonLoopbackSOCKS=true")
	}
}

func TestClientRunStopRedactsAndSanitizesErrors(t *testing.T) {
	const secret = "stop-secret-token-xyz"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprintf(w, `{"error":"boom \x1b[31mansi\x1b[0m tok=%s"}`, secret)
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	var stdout, stderr bytes.Buffer
	code := runClient([]string{"-stop", "-admin", addr, "-admin-token", secret}, &stdout, &stderr, nil)
	if code != 1 {
		t.Fatalf("runClient(-stop) exit = %d, want 1", code)
	}
	got := stderr.String()
	if strings.Contains(got, secret) || strings.Contains(got, "\x1b") {
		t.Fatalf("runStop leaked token or ANSI escape sequence: %q", got)
	}
}

type fakeAutostartRunner struct {
	enabled     bool
	lastTaskXML string
	calls       [][]string
}

func (f *fakeAutostartRunner) Run(_ context.Context, name string, args ...string) autostart.CommandResult {
	f.calls = append(f.calls, append([]string{name}, args...))
	switch {
	case name == "schtasks.exe" && len(args) > 0 && args[0] == "/Query":
		if !f.enabled {
			return autostart.CommandResult{ExitCode: 1, Err: errors.New("not found"), Output: []byte("ERROR: The system cannot find the file specified.")}
		}
		if f.lastTaskXML != "" {
			return autostart.CommandResult{Output: []byte(f.lastTaskXML)}
		}
		return autostart.CommandResult{Output: []byte("<Task><Settings><Enabled>true</Enabled></Settings></Task>")}
	case name == "schtasks.exe" && len(args) > 0 && args[0] == "/Create":
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "/XML" {
				if raw, err := os.ReadFile(args[i+1]); err == nil {
					f.lastTaskXML, err = testutil.TaskXML(raw)
					if err != nil {
						return autostart.CommandResult{ExitCode: 1, Err: err}
					}
				}
			}
		}
		f.enabled = true
		return autostart.CommandResult{}
	case name == "schtasks.exe" && len(args) > 0 && args[0] == "/Delete":
		f.enabled = false
		return autostart.CommandResult{}
	case name == "systemctl" && len(args) >= 2 && args[1] == "is-enabled":
		if !f.enabled {
			return autostart.CommandResult{ExitCode: 1, Err: &exec.ExitError{}}
		}
		return autostart.CommandResult{Output: []byte("enabled\n")}
	case name == "systemctl" && len(args) >= 2 && args[1] == "enable":
		f.enabled = true
		return autostart.CommandResult{}
	case name == "systemctl" && len(args) >= 2 && args[1] == "disable":
		f.enabled = false
		return autostart.CommandResult{}
	default:
		return autostart.CommandResult{}
	}
}

func TestClientCLIAutostartAndAdapter(t *testing.T) {
	const (
		samplePin  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		sampleLink = "rdpbroker://autostartpsk@203.0.113.10:3389?pin=" + samplePin
	)

	t.Setenv("RDP_BROKER_LINK", "")
	t.Setenv("RDP_BROKER_PSK", "")

	for _, bad := range [][]string{
		{"-autostart=invalid"},
		{"-autostart=status", "-doctor"},
		{"-autostart=off", "-daemon"},
		{"-autostart=status", "-link", sampleLink},
		{"-autostart=off", "-psk", "secret"},
		{"-autostart=on", "-insecure", "-psk", "secret"},
		{"-autostart=on", "-server", "203.0.113.10:3389"},
		{"-autostart=on", "-socks", "0.0.0.0:1080"},
		{"-autostart=on", "-socks", "127.0.0.1:0"},
		{"-autostart=on", "-server", "203.0.113.10", "-psk", "secret", "-pin", samplePin},
	} {
		if _, err := parseClientCLI(bad, io.Discard); err == nil {
			t.Fatalf("expected parseClientCLI(%v) to fail", bad)
		}
	}

	tmp := testutil.ExecutableDir(t)
	runner := &fakeAutostartRunner{}
	mgrOpts := autostart.Options{
		OS:        "windows",
		Runner:    runner,
		ExecPath:  writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client.exe")),
		HomeDir:   filepath.Join(tmp, "home"),
		ConfigDir: filepath.Join(tmp, "cfg"),
		UID:       "S-1-5-21-101-202-303-1001",
	}
	deps := clientRunnerDeps{
		newAutostart: func() *autostart.Manager {
			return autostart.New(mgrOpts)
		},
	}

	// Status when disabled.
	var out, errBuf bytes.Buffer
	if code := runClientWithDeps([]string{"-autostart=status"}, &out, &errBuf, nil, deps); code != 0 {
		t.Fatalf("-autostart=status exited %d; stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "autostart: disabled") {
		t.Fatalf("unexpected status output: %q", out.String())
	}

	// On without any existing link fails with actionable save-path hint, not missing PSK (#33).
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-autostart=on"}, &out, &errBuf, nil, deps); code != 1 {
		t.Fatalf("-autostart=on without link exited %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "no connection link file found") {
		t.Fatalf("expected actionable save-path hint on stderr, got %q", errBuf.String())
	}

	// On via RDP_BROKER_LINK saves client.link and enables autostart.
	t.Setenv("RDP_BROKER_LINK", sampleLink)
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-autostart=on"}, &out, &errBuf, nil, deps); code != 0 {
		t.Fatalf("-autostart=on via env exited %d; stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "autostart enabled") || strings.Contains(out.String(), "autostartpsk") {
		t.Fatalf("unexpected enable output: %q", out.String())
	}

	// Status now reports enabled.
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-autostart=status"}, &out, &errBuf, nil, deps); code != 0 {
		t.Fatalf("-autostart=status (enabled) exited %d; stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "autostart: enabled") {
		t.Fatalf("expected enabled status output, got %q", out.String())
	}

	// Off disables autostart.
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-autostart=off"}, &out, &errBuf, nil, deps); code != 0 {
		t.Fatalf("-autostart=off exited %d; stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "autostart disabled") {
		t.Fatalf("unexpected disable output: %q", out.String())
	}

	// On with NO link/PSK/flags falls back to previously saved client.link (#33).
	t.Setenv("RDP_BROKER_LINK", "")
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-autostart=on"}, &out, &errBuf, nil, deps); code != 0 {
		t.Fatalf("-autostart=on fallback to saved link exited %d; stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "autostart enabled") {
		t.Fatalf("unexpected fallback enable output: %q", out.String())
	}

	// Flag mode with invalid -server (no port) fails hard even when client.link already exists (#33).
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-autostart=on", "-server", "203.0.113.10", "-psk", "secret", "-pin", samplePin}, &out, &errBuf, nil, deps); code != 1 {
		t.Fatalf("-autostart=on with portless -server exited %d, want 1", code)
	}

	// Non-loopback SOCKS opt-in propagates to registered OS service definition.
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-autostart=on", "-socks", "0.0.0.0:1080", "-socks-allow-non-loopback", "-pool", "16", "-stream-idle", "2h"}, &out, &errBuf, nil, deps); code != 0 {
		t.Fatalf("-autostart=on with -socks-allow-non-loopback exited %d; stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(runner.lastTaskXML, "-socks 0.0.0.0:1080 -socks-allow-non-loopback -pool 16 -stream-idle 2h") {
		t.Fatalf("registered service missing non-loopback args:\n%s", runner.lastTaskXML)
	}

	// Local TUI flow via runClientWithDeps: NeedsSaveLink prompt, save consent, and status refresh.
	runner2 := &fakeAutostartRunner{}
	deps2 := clientRunnerDeps{
		newAutostart: func() *autostart.Manager {
			return autostart.New(autostart.Options{
				OS:        "windows",
				Runner:    runner2,
				ExecPath:  writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client.exe")),
				HomeDir:   filepath.Join(tmp, "home2"),
				ConfigDir: filepath.Join(tmp, "cfg2"),
				UID:       "S-1-5-21-101-202-303-1001",
			})
		},
		runTUI: func(ctx context.Context, tc tui.Client, opts tui.Options) error {
			cfgFor := func(mode autostart.Mode, allowSave bool) autostart.Config {
				socks := strings.TrimSpace(tc.Snapshot().SOCKSAddr)
				if socks == "" {
					socks = strings.TrimSpace(opts.Autostart.SOCKSAddr)
				}
				return autostart.Config{
					Mode:                  mode,
					SOCKSAddr:             socks,
					AllowNonLoopbackSOCKS: opts.Autostart.AllowNonLoopbackSOCKS,
					Insecure:              opts.Autostart.Insecure || tc.Snapshot().Insecure,
					CanonicalLink:         opts.Autostart.CanonicalLink,
					LinkFilePath:          opts.Autostart.LinkFilePath,
					AllowSave:             allowSave,
				}
			}
			info, err := opts.Autostart.Manager.Apply(ctx, cfgFor(autostart.ModeStatus, false))
			if err != nil {
				return fmt.Errorf("Status: %w", err)
			}
			if !info.NeedsSaveLink || info.SaveLinkPath == "" {
				return fmt.Errorf("expected NeedsSaveLink=true, got %+v", info)
			}
			if _, err := opts.Autostart.Manager.Apply(ctx, cfgFor(autostart.ModeOn, false)); !errors.Is(err, autostart.ErrLinkRequired) {
				return fmt.Errorf("expected ErrLinkRequired when saveLink=false, got %v", err)
			}
			enInfo, err := opts.Autostart.Manager.Apply(ctx, cfgFor(autostart.ModeOn, true))
			if err != nil {
				return fmt.Errorf("Enable(true): %w", err)
			}
			if !enInfo.Enabled {
				return fmt.Errorf("expected Enabled=true after save, got %+v", enInfo)
			}
			if _, err := opts.Autostart.Manager.Apply(ctx, cfgFor(autostart.ModeOff, false)); err != nil {
				return fmt.Errorf("Disable: %w", err)
			}
			infoAfter, err := opts.Autostart.Manager.Apply(ctx, cfgFor(autostart.ModeStatus, false))
			if err != nil {
				return fmt.Errorf("Status after disable: %w", err)
			}
			if infoAfter.NeedsSaveLink {
				return fmt.Errorf("expected NeedsSaveLink=false when saved link matches, got %+v", infoAfter)
			}
			return nil
		},
	}
	t.Setenv("RDP_BROKER_LINK", sampleLink)
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-socks", "127.0.0.1:0", "-tui=on"}, &out, &errBuf, nil, deps2); code != 0 {
		t.Fatalf("local TUI autostart flow exited %d; stderr=%s", code, errBuf.String())
	}
	t.Setenv("RDP_BROKER_LINK", "")

	// Local TUI in -insecure mode blocks autostart.
	depsInsecure := clientRunnerDeps{
		newAutostart: deps2.newAutostart,
		runTUI: func(ctx context.Context, tc tui.Client, opts tui.Options) error {
			cfg := autostart.Config{
				Mode:          autostart.ModeStatus,
				SOCKSAddr:     tc.Snapshot().SOCKSAddr,
				Insecure:      opts.Autostart.Insecure || tc.Snapshot().Insecure,
				CanonicalLink: opts.Autostart.CanonicalLink,
				LinkFilePath:  opts.Autostart.LinkFilePath,
			}
			info, err := opts.Autostart.Manager.Apply(ctx, cfg)
			if err != nil {
				return err
			}
			if info.BlockedReason == "" {
				return fmt.Errorf("expected BlockedReason in -insecure mode, got %+v", info)
			}
			cfg.Mode = autostart.ModeOn
			cfg.AllowSave = true
			if _, err := opts.Autostart.Manager.Apply(ctx, cfg); !errors.Is(err, autostart.ErrInsecureUnsupported) {
				return fmt.Errorf("expected ErrInsecureUnsupported, got %v", err)
			}
			return nil
		},
	}
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-server", "127.0.0.1:1", "-socks", "127.0.0.1:0", "-insecure", "-psk", "test-psk", "-tui=on"}, &out, &errBuf, nil, depsInsecure); code != 0 {
		t.Fatalf("insecure TUI autostart check exited %d; stderr=%s", code, errBuf.String())
	}

	// Attach mode without saved link shows BlockedReason.
	const attachTok = "attach-autostart-test-tok"
	var daemonSOCKS atomic.Value
	var daemonAllowNonLoopback atomic.Bool
	daemonSOCKS.Store("127.0.0.1:1080")
	daemonSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/status":
			_ = json.NewEncoder(w).Encode(client.ClientStatusSnapshot{
				State:                 client.StateConnected,
				SOCKSAddr:             daemonSOCKS.Load().(string),
				AllowNonLoopbackSOCKS: daemonAllowNonLoopback.Load(),
			})
		case "/api/v1/logs":
			_ = json.NewEncoder(w).Encode([]any{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer daemonSrv.Close()
	adminAddr := strings.TrimPrefix(daemonSrv.URL, "https://")
	daemonStatePath := filepath.Join(t.TempDir(), adminapi.ClientStateFile)
	lease, err := adminapi.AcquireRuntimeState(daemonStatePath, adminapi.RuntimeState{AdminAddr: adminAddr, AdminScheme: "https", CertPin: proto.CertPinFromDER(daemonSrv.Certificate().Raw).String(), Token: attachTok})
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()

	depsAttachEmpty := clientRunnerDeps{
		newAutostart: func() *autostart.Manager {
			return autostart.New(autostart.Options{
				OS:        "windows",
				Runner:    &fakeAutostartRunner{},
				ExecPath:  writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client.exe")),
				HomeDir:   filepath.Join(tmp, "home3"),
				ConfigDir: filepath.Join(tmp, "cfg3"),
				UID:       "S-1-5-21-101-202-303-1001",
			})
		},
		runTUI: func(ctx context.Context, tc tui.Client, opts tui.Options) error {
			info, err := opts.Autostart.Manager.Apply(ctx, autostart.Config{
				Mode:      autostart.ModeStatus,
				SOCKSAddr: tc.Snapshot().SOCKSAddr,
				Insecure:  opts.Autostart.Insecure || tc.Snapshot().Insecure,
			})
			if err != nil {
				return err
			}
			if info.BlockedReason == "" {
				return fmt.Errorf("expected BlockedReason in attach mode without saved link, got %+v", info)
			}
			return nil
		},
	}
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-attach", "-state-file", daemonStatePath, "-admin", adminAddr, "-admin-token", attachTok}, &out, &errBuf, nil, depsAttachEmpty); code != 0 {
		t.Fatalf("attach empty link TUI flow exited %d; stderr=%s", code, errBuf.String())
	}

	// Attach mode fails closed when daemon snapshot reports non-loopback SOCKSAddr
	// without AllowNonLoopbackSOCKS=true, and preserves opt-in when snapshot sets it.
	daemonSOCKS.Store("0.0.0.0:1080")
	daemonAllowNonLoopback.Store(false)
	runnerAttachNonLoop := &fakeAutostartRunner{}
	mgrAttach := autostart.New(autostart.Options{
		OS:        "windows",
		Runner:    runnerAttachNonLoop,
		ExecPath:  writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client.exe")),
		HomeDir:   filepath.Join(tmp, "home4"),
		ConfigDir: filepath.Join(tmp, "cfg4"),
		UID:       "S-1-5-21-101-202-303-1001",
	})
	if _, err := mgrAttach.SaveLinkFile("", sampleLink); err != nil {
		t.Fatal(err)
	}
	driveAutostartPressB := func(confirm bool) func(context.Context, tui.Client, tui.Options) error {
		return func(ctx context.Context, tc tui.Client, opts tui.Options) error {
			// Drive real tui.Model in attach mode to verify SOCKSAddr / AllowNonLoopbackSOCKS flow end-to-end.
			opts.TickInterval = time.Hour
			opts.NoUpdateCheck = true
			m := tui.NewModel(tc, opts)
			var drive func(tea.Cmd)
			drive = func(c tea.Cmd) {
				if c == nil {
					return
				}
				msg := c()
				if msg == nil {
					return
				}
				if batch, ok := msg.(tea.BatchMsg); ok {
					for _, sub := range batch {
						drive(sub)
					}
					return
				}
				next, nextCmd := m.Update(msg)
				m = next.(tui.Model)
				drive(nextCmd)
			}
			next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
			m = next.(tui.Model)
			drive(cmd)
			if confirm {
				if !strings.Contains(m.View(), "0.0.0.0:1080") {
					return fmt.Errorf("expected non-loopback confirmation prompt mentioning 0.0.0.0:1080, got view:\n%s", m.View())
				}
				next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
				m = next.(tui.Model)
				drive(cmd)
			}
			return nil
		}
	}

	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-attach", "-state-file", daemonStatePath, "-admin", adminAddr, "-admin-token", attachTok}, &out, &errBuf, nil, clientRunnerDeps{
		newAutostart: func() *autostart.Manager { return mgrAttach },
		runTUI:       driveAutostartPressB(false),
	}); code != 0 {
		t.Fatalf("attach non-loopback fail-closed TUI flow exited %d; stderr=%s", code, errBuf.String())
	}
	if runnerAttachNonLoop.lastTaskXML != "" {
		t.Fatalf("expected fail-closed attach without AllowNonLoopbackSOCKS not to register task:\n%s", runnerAttachNonLoop.lastTaskXML)
	}

	daemonAllowNonLoopback.Store(true)
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-attach", "-state-file", daemonStatePath, "-admin", adminAddr, "-admin-token", attachTok}, &out, &errBuf, nil, clientRunnerDeps{
		newAutostart: func() *autostart.Manager { return mgrAttach },
		runTUI:       driveAutostartPressB(false),
	}); code != 0 {
		t.Fatalf("attach non-loopback unconfirmed TUI flow exited %d; stderr=%s", code, errBuf.String())
	}
	if runnerAttachNonLoop.lastTaskXML != "" {
		t.Fatalf("expected unconfirmed non-loopback attach not to register task before y confirmation:\n%s", runnerAttachNonLoop.lastTaskXML)
	}

	depsAttachNonLoop := clientRunnerDeps{
		newAutostart: func() *autostart.Manager { return mgrAttach },
		runTUI:       driveAutostartPressB(true),
	}
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-attach", "-state-file", daemonStatePath, "-admin", adminAddr, "-admin-token", attachTok}, &out, &errBuf, nil, depsAttachNonLoop); code != 0 {
		t.Fatalf("attach non-loopback TUI flow exited %d; stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(runnerAttachNonLoop.lastTaskXML, "-socks 0.0.0.0:1080 -socks-allow-non-loopback") {
		t.Fatalf("attach non-loopback autostart missing opt-in flag in registered service:\n%s", runnerAttachNonLoop.lastTaskXML)
	}
}

func TestClientCLIAutostartErrorAndTerminalSanitization(t *testing.T) {
	t.Setenv("RDP_BROKER_LINK", "")
	t.Setenv("RDP_BROKER_PSK", "")

	// 1. parseClientCLI errors routed through cli.SanitizeError redact PSK and escape ANSI.
	var out, errBuf bytes.Buffer
	if code := runClientWithDeps([]string{"-link", "rdpbroker://secret-psk@bad\x1b[31mhost:3389"}, &out, &errBuf, nil, clientRunnerDeps{}); code != 1 {
		t.Fatalf("malformed -link exited %d, want 1", code)
	}
	if strings.Contains(errBuf.String(), "secret-psk") || strings.Contains(errBuf.String(), "\x1b") {
		t.Fatalf("parseClientCLI error leaked PSK or ANSI: %q", errBuf.String())
	}

	// 2. Insecure default client.link fails with actionable permissions error instead of missing-link error.
	tmp := testutil.ExecutableDir(t)
	cfgDir := filepath.Join(tmp, "cfg-\u009b31mansi")
	mgr := autostart.New(autostart.Options{
		OS:        "windows",
		Runner:    &fakeAutostartRunner{},
		ExecPath:  writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client.exe")),
		HomeDir:   filepath.Join(tmp, "home"),
		ConfigDir: cfgDir,
		UID:       "S-1-5-21-101-202-303-1001",
	})
	defLink, err := mgr.DefaultLinkFilePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(defLink), 0o700); err != nil {
		t.Fatal(err)
	}
	const sampleLink = "rdpbroker://autostartpsk@203.0.113.10:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(defLink, []byte(sampleLink+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(defLink, 0o644); err != nil {
			t.Fatal(err)
		}
		if info, serr := os.Stat(defLink); serr == nil && info.Mode().Perm()&0o077 == 0 {
			t.Skipf("umask prevented 0644 (got %#o)", info.Mode().Perm())
		}
	}

	deps := clientRunnerDeps{
		newAutostart: func() *autostart.Manager { return mgr },
	}
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-autostart=on"}, &out, &errBuf, nil, deps); code != 1 {
		t.Fatalf("-autostart=on with insecure default link exited %d, want 1", code)
	}
	if strings.Contains(errBuf.String(), "no connection link file found") {
		t.Fatalf("expected actionable permissions error instead of missing-link hint, got %q", errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "insecure file ownership or permissions") {
		t.Fatalf("expected insecure permissions error on stderr, got %q", errBuf.String())
	}

	// 3. runAutostart sanitizes LinkFile and ConfigPath before printing to stdout.
	if _, err := mgr.SaveLinkFile("", sampleLink); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-autostart=on"}, &out, &errBuf, nil, deps); code != 0 {
		t.Fatalf("-autostart=on exited %d; stderr=%s", code, errBuf.String())
	}
	if strings.Contains(out.String(), "\u009b") {
		t.Fatalf("runAutostart stdout contained raw C1 CSI control rune: %q", out.String())
	}

	// Also verify -autostart=status on Linux backend with C1 CSI in ConfigDir sanitizes ConfigPath.
	linuxMgr := autostart.New(autostart.Options{
		OS:        "linux",
		Runner:    &fakeAutostartRunner{},
		ExecPath:  writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client")),
		HomeDir:   filepath.Join(tmp, "home-linux"),
		ConfigDir: filepath.Join(tmp, "cfg-\u009b31mansi"),
		UID:       "1000",
	})
	linuxDeps := clientRunnerDeps{
		newAutostart: func() *autostart.Manager { return linuxMgr },
	}
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-autostart=status"}, &out, &errBuf, nil, linuxDeps); code != 0 {
		t.Fatalf("-autostart=status exited %d; stderr=%s", code, errBuf.String())
	}
	if strings.Contains(out.String(), "\u009b") {
		t.Fatalf("runAutostart status stdout contained raw C1 CSI control rune: %q", out.String())
	}
}

func TestClientCLIPoolFlag(t *testing.T) {
	t.Parallel()

	cfg, err := parseClientArgs([]string{"-insecure", "-psk", "pool-test-psk"}, io.Discard)
	if err != nil {
		t.Fatalf("default -pool parseClientArgs: %v", err)
	}
	if cfg.PoolSize != 8 {
		t.Fatalf("default PoolSize = %d, want 8", cfg.PoolSize)
	}

	for _, n := range []int{1, 2, 8, 16} {
		cfg, err := parseClientArgs([]string{"-insecure", "-psk", "pool-test-psk", "-pool", fmt.Sprintf("%d", n)}, io.Discard)
		if err != nil {
			t.Fatalf("-pool %d parseClientArgs: %v", n, err)
		}
		if cfg.PoolSize != n {
			t.Fatalf("-pool %d -> PoolSize = %d, want %d", n, cfg.PoolSize, n)
		}
	}

	for _, mode := range []string{"on", "start"} {
		for _, flags := range [][]string{nil, {"-server", "127.0.0.1:3389", "-psk", "test", "-pin", strings.Repeat("a", 64)}} {
			opts, err := parseClientCLI(append([]string{"-autostart=" + mode, "-pool", "16", "-stream-idle", "2h"}, flags...), io.Discard)
			if err != nil || opts.AutostartConfig.PoolSize != 16 || opts.AutostartConfig.StreamIdle != "2h" {
				t.Fatalf("startup options dropped for %s: %v", mode, err)
			}
		}
	}
	const sampleLink = "rdpbroker://poolpsk@203.0.113.10:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cfg, err = parseClientArgs([]string{"-link", sampleLink, "-pool", "4"}, io.Discard)
	if err != nil {
		t.Fatalf("-link with -pool 4: %v", err)
	}
	if cfg.PoolSize != 4 {
		t.Fatalf("-link with -pool 4 -> PoolSize = %d, want 4", cfg.PoolSize)
	}

	for _, bad := range []int{-1, 0, 17} {
		if _, err := parseClientArgs([]string{"-insecure", "-psk", "pool-test-psk", "-pool", fmt.Sprintf("%d", bad)}, io.Discard); err == nil {
			t.Fatalf("expected error for invalid -pool %d", bad)
		}
	}
}

func TestClientStaleStateFileWithLiveNonOwnerPID(t *testing.T) {
	var hits atomic.Int32
	dummyAdmin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer dummyAdmin.Close()
	dummyAddr := strings.TrimPrefix(dummyAdmin.URL, "http://")

	for _, action := range []string{"-stop", "-attach"} {
		t.Run(action, func(t *testing.T) {
			statePath := filepath.Join(t.TempDir(), "run", adminapi.ClientStateFile)
			if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(adminapi.RuntimeState{
				PID:       os.Getpid(),
				AdminAddr: dummyAddr,
				Token:     "stale-client-token",
				StartedAt: time.Now().UTC(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := securefile.WriteOwnerOnlyFile(statePath, raw); err != nil {
				t.Fatal(err)
			}
			if err := securefile.WriteOwnerOnlyFile(statePath+".lock", nil); err != nil {
				t.Fatal(err)
			}

			deps := clientRunnerDeps{
				runTUI: func(context.Context, tui.Client, tui.Options) error {
					return errors.New("unexpected TUI launch on stale attach")
				},
			}
			var stdout, stderr bytes.Buffer
			if code := runClientWithDeps([]string{action, "-state-file", statePath}, &stdout, &stderr, nil, deps); code != 1 {
				t.Fatalf("runClient(%s stale live PID) = %d, want 1; stderr=%s", action, code, stderr.String())
			}
			if !strings.Contains(stderr.String(), "no running daemon / removed stale runtime state file") {
				t.Fatalf("expected stale state cleanup message on stderr, got:\n%s", stderr.String())
			}
			if _, serr := os.Stat(statePath); !errors.Is(serr, os.ErrNotExist) {
				t.Fatalf("expected stale state file removed, stat err = %v", serr)
			}
			if _, serr := os.Stat(statePath + ".lock"); !errors.Is(serr, os.ErrNotExist) {
				t.Fatalf("expected stale lock file removed, stat err = %v", serr)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("expected stale client -stop/-attach not to dial recorded addr, got %d hits", hits.Load())
	}
}

func TestClientCLIAttachAndStopModeIsolationAndLogLevel(t *testing.T) {
	t.Setenv("RDP_BROKER_ADMIN_TOKEN", "")
	opts, err := parseClientCLI([]string{"-attach", "-admin", "127.0.0.1:9191", "-admin-token", "tok"}, io.Discard)
	if err != nil {
		t.Fatalf("parseClientCLI(-attach -admin): %v", err)
	}
	if opts.Config.StateFile != "" {
		t.Fatalf("-attach -admin without -state-file set StateFile = %q, want empty", opts.Config.StateFile)
	}

	for _, bad := range [][]string{
		{"-attach", "-log-level", "verbose"},
		{"-stop", "-log-level", "bogus"},
		{"-attach", "-server", "127.0.0.1:3389"},
		{"-attach", "-pool", "4"},
		{"-stop", "-server", "127.0.0.1:3389"},
		{"-stop", "-psk", "secret"},
		{"-update", "-socks", ""},
		{"-update", "-socks", "bad-socks"},
		{"-update", "-server", "127.0.0.1:3389"},
		{"-update", "-tui=off"},
		{"-autostart=on", "-admin", "127.0.0.1:9090"},
		{"-autostart=off", "-pool", "4"},
		{"-autostart=status", "-pool", "4"},
		{"-stop", "-no-update-check"},
		{"-stop", "-log-level", "info"},
		{"-doctor", "-insecure", "-psk", "secret", "-admin", "127.0.0.1:9090"},
		{"-speedtest", "-insecure", "-psk", "secret", "-state-file", "foo.json"},
	} {
		if _, err := parseClientCLI(bad, io.Discard); err == nil {
			t.Fatalf("parseClientCLI(%v) succeeded, want error", bad)
		}
	}

	// Malformed link containing spaces/quotes in PSK must not leak PSK fragment on stderr.
	t.Setenv("RDP_BROKER_LINK", "")
	for _, badLink := range []string{
		"rdpbroker://my secret psk@203.0.113.10:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"rdpbroker://secret\"psk@203.0.113.10:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		strings.Repeat("\u0130", 8) + "RDPBROKER://cli-secret-psk@203.0.113.10:3389?pin=bad",
		"rdpbroker://cli%20secret-psk@203.0.113.10:badport",
		"rdpbroker://cli-secret-psk\x00x@203.0.113.10:3389",
		"rdpbroker://cli-secret-psk@bad host:3389",
	} {
		var out, errBuf bytes.Buffer
		if code := runClientWithDeps([]string{"-link", badLink}, &out, &errBuf, nil, clientRunnerDeps{}); code != 1 {
			t.Fatalf("malformed -link exited %d, want 1", code)
		}
		if strings.Contains(errBuf.String(), "secret") || strings.Contains(errBuf.String(), "psk") {
			t.Fatalf("malformed -link leaked PSK on stderr: %q", errBuf.String())
		}
	}

	// Ambient RDP_BROKER_PSK must not hijack bare -autostart=on away from client.link fallback.
	t.Setenv("RDP_BROKER_PSK", "ambient-unrelated-psk")
	if opts, err := parseClientCLI([]string{"-autostart=on"}, io.Discard); err != nil {
		t.Fatalf("parseClientCLI(-autostart=on with ambient RDP_BROKER_PSK): %v", err)
	} else if opts.AutostartConfig.Mode != autostart.ModeOn {
		t.Fatalf("AutostartConfig.Mode = %q, want on", opts.AutostartConfig.Mode)
	}
}

func TestClientCLIAutostartSaveLinkAndStartModes(t *testing.T) {
	const sampleLink = "rdpbroker://cli-save-link-psk@203.0.113.10:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tmp := testutil.ExecutableDir(t)
	runner := &fakeAutostartRunner{}
	deps := clientRunnerDeps{
		newAutostart: func() *autostart.Manager {
			return autostart.New(autostart.Options{
				OS:        "windows",
				Runner:    runner,
				ExecPath:  writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client.exe")),
				HomeDir:   filepath.Join(tmp, "home"),
				ConfigDir: filepath.Join(tmp, "cfg"),
				UID:       "S-1-5-21-101-202-303-1001",
			})
		},
	}

	customLink := filepath.Join(tmp, "custom", "saved.link")
	t.Setenv("RDP_BROKER_LINK", "\xef\xbb\xbf"+sampleLink)
	var out, errBuf bytes.Buffer
	if code := runClientWithDeps([]string{"-autostart=save-link", "-link-file", customLink}, &out, &errBuf, nil, deps); code != 0 {
		t.Fatalf("-autostart=save-link exited %d; stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "autostart link saved (link_file="+customLink+")") {
		t.Fatalf("unexpected -autostart=save-link stdout: %q", out.String())
	}
	if len(runner.calls) != 0 {
		t.Fatalf("-autostart=save-link touched runner unexpectedly: %+v", runner.calls)
	}

	// Reject disallowed flags with -autostart=save-link and -autostart=start.
	for _, bad := range [][]string{
		{"-autostart=save-link", "-socks", "127.0.0.1:1080"},
		{"-autostart=save-link", "-insecure"},
		{"-autostart=start", "-admin", "127.0.0.1:9090"},
	} {
		if _, err := parseClientCLI(bad, io.Discard); err == nil {
			t.Fatalf("parseClientCLI(%v) succeeded, want error", bad)
		}
	}

	t.Setenv("RDP_BROKER_LINK", "")
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-autostart=start", "-link-file", customLink, "-socks", "127.0.0.1:1080"}, &out, &errBuf, nil, deps); code != 0 {
		t.Fatalf("-autostart=start exited %d; stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "autostart enabled and started") {
		t.Fatalf("unexpected -autostart=start stdout: %q", out.String())
	}
	var sawRun bool
	for _, call := range runner.calls {
		if len(call) >= 3 && call[0] == "schtasks.exe" && call[1] == "/Run" {
			sawRun = true
		}
	}
	if !sawRun {
		t.Fatalf("-autostart=start did not invoke schtasks /Run: %+v", runner.calls)
	}

	cliLink := filepath.Join(tmp, "custom", "cli.link")
	out.Reset()
	errBuf.Reset()
	if code := runClientWithDeps([]string{"-autostart=save-link", "-link", sampleLink, "-link-file", cliLink}, &out, &errBuf, nil, deps); code != 0 {
		t.Fatalf("-autostart=save-link -link exited %d; stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), linkCLIWarning) {
		t.Fatalf("expected link CLI warning on stderr for -autostart=save-link -link, got %q", errBuf.String())
	}
	if !strings.Contains(out.String(), "autostart link saved (link_file="+cliLink+")") {
		t.Fatalf("unexpected -autostart=save-link -link stdout: %q", out.String())
	}
}

func TestClientCLISanitizesFlagAndStartupSecrets(t *testing.T) {
	const leakLink = "rdpbroker://flag-secret-psk@203.0.113.10:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const leakTok = "flag-secret-admin-tok"
	t.Setenv("RDP_BROKER_LINK", "")
	t.Setenv("RDP_BROKER_PSK", "")
	t.Setenv("RDP_BROKER_ADMIN_TOKEN", "")

	var flagOut bytes.Buffer
	if _, err := parseClientCLI([]string{"-link", leakLink, "-admin-token", leakTok, "-unknown-flag"}, &flagOut); err == nil {
		t.Fatal("expected parse error for -unknown-flag")
	}
	if strings.Contains(flagOut.String(), "flag-secret-psk") || strings.Contains(flagOut.String(), leakTok) {
		t.Fatalf("flag output leaked secrets:\n%s", flagOut.String())
	}

	var out, errBuf bytes.Buffer
	if code := runClient([]string{"-attach", "-state-file=", "-admin", "127.0.0.1:1", "-admin-token", leakTok, "-tui=off"}, &out, &errBuf, nil); code == 0 {
		t.Fatal("expected attach failure for -tui=off or unreachable admin")
	}
	if strings.Contains(errBuf.String(), leakTok) {
		t.Fatalf("startup stderr leaked admin token:\n%s", errBuf.String())
	}
}

func writeTestExecutable(t *testing.T, path string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSpeedTestManualUploadComparison(t *testing.T) {
	base := []string{"-insecure", "-psk", "upload-test-only"}
	for _, args := range [][]string{{"-speedtest-multi-upload"}, {"-speedtest", "-speedtest-multi-upload", "-speedtest-no-upload"}, {"-daemon", "-speedtest-multi-upload"}} {
		if _, err := parseClientCLI(append(base, args...), io.Discard); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	for _, extra := range []bool{false, true} {
		args := append(base, "-speedtest")
		if extra {
			args = append(args, "-speedtest-multi-upload")
		}
		got, err := parseClientCLI(args, io.Discard)
		if err != nil || got.SpeedTestOpts.CompareUploads != extra {
			t.Fatalf("compare %t: %+v %v", extra, got.SpeedTestOpts, err)
		}
	}
}

func TestOccupiedLocalPortKeepsOriginalListener(t *testing.T) {
	isolateUpdateHome(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, daemon := range []bool{false, true} {
		args := []string{"-socks", ln.Addr().String(), "-server", "127.0.0.1:1", "-psk", "test-conflict-only", "-insecure"}
		if daemon {
			args = append(args, "-daemon", "-state-file", filepath.Join(t.TempDir(), "disabled.json"))
		}
		var stderr bytes.Buffer
		code := runClientWithDeps(args, io.Discard, &stderr, nil, clientRunnerDeps{unified: true})
		if code == 0 || !strings.Contains(stderr.String(), "local port") || !strings.Contains(stderr.String(), "foreground client") {
			t.Fatalf("unhelpful conflict: %d %s", code, stderr.String())
		}
	}
	c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}
