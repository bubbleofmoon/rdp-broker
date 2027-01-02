package servercmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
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

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

func TestRunServerExitsOnUnexpectedListenerClose(t *testing.T) {
	for _, mode := range []string{"off", "on"} {
		t.Run(mode, func(t *testing.T) {
			t.Chdir(t.TempDir())
			deps := serverRunnerDeps{
				listenTCP: func(network, address string) (net.Listener, error) {
					ln, err := net.Listen(network, address)
					if err != nil {
						return nil, err
					}
					return ln, ln.Close()
				},
				runTUI: func(ctx context.Context, _ tui.ServerBackend, _ tui.Options) error {
					<-ctx.Done()
					return ctx.Err()
				},
			}
			var stderr bytes.Buffer
			sigCh := make(chan os.Signal, 1)
			done := make(chan int, 1)
			args := []string{"-listen", "127.0.0.1:0", "-psk", "test-server-psk", "-replay-file=", "-state-file=", "-tui", mode}
			go func() { done <- runServerWithDeps(args, io.Discard, &stderr, sigCh, deps) }()
			select {
			case code := <-done:
				if code != 1 || !strings.Contains(stderr.String(), "TCP listener failed") {
					t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
				}
			case <-time.After(5 * time.Second):
				sigCh <- os.Interrupt
				<-done
				t.Fatal("server did not exit without an OS signal")
			}
		})
	}
}

func TestRunServerRefusesUnrelatedStateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unrelated.json")
	const data = `{"note":"started_at",`
	if err := securefile.WriteOwnerOnlyFile(path, []byte(data)); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	args := []string{"-listen", "127.0.0.1:0", "-psk", "test-server-psk", "-state-file", path, "-tui", "off"}
	if code := runServer(args, io.Discard, &stderr, nil); code != 1 || !strings.Contains(stderr.String(), "non-state file") {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != data {
		t.Fatalf("unrelated file changed: %q, %v", got, err)
	}
}

func TestServerCLIAutoCertPersistenceAndRestartReuse(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	var logBuf1 bytes.Buffer
	srv1, err := initServer([]string{"-listen", "127.0.0.1:0", "-psk", "cert-test-psk"}, io.Discard, log.New(&logBuf1, "", 0))
	if err != nil {
		t.Fatalf("first initServer: %v", err)
	}
	if err := srv1.Start(); err != nil {
		t.Fatalf("srv1.Start: %v", err)
	}
	pin1 := srv1.CertPin()
	_ = srv1.Close()

	if !strings.Contains(logBuf1.String(), "cert_pin="+pin1) {
		t.Fatalf("startup log %q missing cert_pin=%s", logBuf1.String(), pin1)
	}
	if _, err := os.Stat(filepath.Join(dir, "rdp-broker-cert.pem")); err != nil {
		t.Fatalf("expected ./rdp-broker-cert.pem in working dir: %v", err)
	}
	keyInfo, err := os.Stat(filepath.Join(dir, "rdp-broker-key.pem"))
	if err != nil {
		t.Fatalf("expected ./rdp-broker-key.pem in working dir: %v", err)
	}
	if runtime.GOOS != "windows" && keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("rdp-broker-key.pem mode = %#o, want 0600", keyInfo.Mode().Perm())
	}

	var logBuf2 bytes.Buffer
	srv2, err := initServer([]string{"-listen", "127.0.0.1:0", "-psk", "cert-test-psk"}, io.Discard, log.New(&logBuf2, "", 0))
	if err != nil {
		t.Fatalf("second initServer: %v", err)
	}
	defer srv2.Close()

	if srv2.CertPin() != pin1 {
		t.Fatalf("restarted server CertPin = %s, want %s", srv2.CertPin(), pin1)
	}
}

func TestServerCLIExplicitCertErrorsAndSuccess(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	// Seed an explicit cert/key pair in a subdirectory first via another dir.
	seedDir := t.TempDir()
	seedCert := filepath.Join(seedDir, "rdp-broker-cert.pem")
	seedKey := filepath.Join(seedDir, "rdp-broker-key.pem")
	seedWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(seedDir); err != nil {
		t.Fatal(err)
	}
	seedSrv, err := initServer([]string{"-listen", "127.0.0.1:0", "-psk", "cert-test-psk"}, io.Discard, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("seed initServer: %v", err)
	}
	_ = seedSrv.Close()
	if err := os.Chdir(seedWd); err != nil {
		t.Fatal(err)
	}

	// Missing explicit files must fail loudly without creating auto files.
	if _, err := initServer([]string{
		"-listen", "127.0.0.1:0",
		"-psk", "cert-test-psk",
		"-cert", filepath.Join(dir, "nope.pem"),
		"-key", filepath.Join(dir, "nope.key"),
	}, io.Discard, log.New(io.Discard, "", 0)); err == nil {
		t.Fatal("expected error for missing explicit -cert/-key")
	}
	if _, err := os.Stat(filepath.Join(dir, "rdp-broker-cert.pem")); !os.IsNotExist(err) {
		t.Fatalf("auto cert was created after missing explicit cert/key error")
	}

	// Half-pair (-cert only, -key only) must fail loudly at arg validation.
	if _, err := parseServerArgs([]string{"-psk", "cert-test-psk", "-cert", seedCert}, io.Discard); err == nil {
		t.Fatal("expected error when only -cert is provided to parseServerArgs")
	}
	if _, err := parseServerArgs([]string{"-psk", "cert-test-psk", "-key", seedKey}, io.Discard); err == nil {
		t.Fatal("expected error when only -key is provided to parseServerArgs")
	}
	if _, err := initServer([]string{"-psk", "cert-test-psk", "-cert", seedCert}, io.Discard, log.New(io.Discard, "", 0)); err == nil {
		t.Fatal("expected error when only -cert is provided")
	}
	if _, err := initServer([]string{"-psk", "cert-test-psk", "-key", seedKey}, io.Discard, log.New(io.Discard, "", 0)); err == nil {
		t.Fatal("expected error when only -key is provided")
	}

	// Valid explicit pair works and exposes matching CertPin.
	srv, err := initServer([]string{
		"-listen", "127.0.0.1:0",
		"-psk", "cert-test-psk",
		"-cert", seedCert,
		"-key", seedKey,
	}, io.Discard, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("valid explicit initServer: %v", err)
	}
	defer srv.Close()
	if srv.CertPin() != seedSrv.CertPin() {
		t.Fatalf("explicit CertPin = %s, want %s", srv.CertPin(), seedSrv.CertPin())
	}
}

func TestServerCLIPSKPrecedenceAndAllowPrivateFlag(t *testing.T) {
	t.Run("default_allow_private_false_and_missing_psk_fails_closed", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "")
		if _, err := parseServerArgs(nil, io.Discard); err == nil {
			t.Fatal("expected fail-closed error when PSK is omitted")
		}
		var noPSKOut, noPSKErr bytes.Buffer
		if code := runServer([]string{"-listen", "127.0.0.1:0", "-replay-file=", "-tui=off"}, &noPSKOut, &noPSKErr, nil); code != 1 {
			t.Fatalf("runServer without PSK exited %d, want 1", code)
		}
		cfg, err := parseServerArgs([]string{"-psk", "test-server-psk"}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(-psk): %v", err)
		}
		if cfg.AllowPrivate {
			t.Fatal("default AllowPrivate = true, want false")
		}
	})

	t.Run("allow_private_flag", func(t *testing.T) {
		cfg, err := parseServerArgs([]string{"-psk", "test-server-psk", "-allow-private"}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(-allow-private): %v", err)
		}
		if !cfg.AllowPrivate {
			t.Fatal("AllowPrivate = false, want true")
		}
	})

	t.Run("env_and_explicit_psk_precedence", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "env-server-psk")
		cfg, err := parseServerArgs(nil, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(env): %v", err)
		}
		if string(cfg.PSK) != "env-server-psk" {
			t.Fatalf("PSK = %q, want env-server-psk", cfg.PSK)
		}

		cfg, err = parseServerArgs([]string{"-psk", "flag-server-psk"}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(-psk): %v", err)
		}
		if string(cfg.PSK) != "flag-server-psk" {
			t.Fatalf("PSK = %q, want flag-server-psk", cfg.PSK)
		}

		if _, err := parseServerArgs([]string{"-psk", ""}, io.Discard); err == nil {
			t.Fatal("expected error for explicit empty -psk even with RDP_BROKER_PSK set")
		}
	})

	t.Run("psk_file_precedence_and_errors", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "env-server-psk")
		pskPath := filepath.Join(t.TempDir(), "server.psk")
		if err := securefile.WriteOwnerOnlyFile(pskPath, []byte("file-server-psk\r\n")); err != nil {
			t.Fatal(err)
		}
		cfg, err := parseServerArgs([]string{"-psk", "flag-server-psk", "-psk-file", pskPath}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(-psk-file): %v", err)
		}
		if string(cfg.PSK) != "file-server-psk" {
			t.Fatalf("PSK = %q, want file-server-psk", cfg.PSK)
		}

		if _, err := parseServerArgs([]string{"-psk-file", filepath.Join(t.TempDir(), "missing.psk")}, io.Discard); err == nil {
			t.Fatal("expected error for missing -psk-file")
		}
		emptyPath := filepath.Join(t.TempDir(), "empty.psk")
		if err := securefile.WriteOwnerOnlyFile(emptyPath, []byte("  \n")); err != nil {
			t.Fatal(err)
		}
		if _, err := parseServerArgs([]string{"-psk-file", emptyPath}, io.Discard); err == nil {
			t.Fatal("expected error for whitespace-only -psk-file")
		}
	})
}

func TestServerCLIReplayFileFlagAndStartupErrors(t *testing.T) {
	t.Run("default_and_explicit_flags", func(t *testing.T) {
		cfg, err := parseServerArgs([]string{"-psk", "replay-test-psk"}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(-psk): %v", err)
		}
		if cfg.ReplayFile != "./rdp-broker-replay.log" {
			t.Fatalf("default ReplayFile = %q, want ./rdp-broker-replay.log", cfg.ReplayFile)
		}

		custom := filepath.Join(t.TempDir(), "custom-replay.log")
		cfg2, err := parseServerArgs([]string{"-psk", "replay-test-psk", "-replay-file", custom}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(-replay-file): %v", err)
		}
		if cfg2.ReplayFile != custom {
			t.Fatalf("ReplayFile = %q, want %q", cfg2.ReplayFile, custom)
		}
		if cfg2.TrafficFile != custom+".traffic.json" {
			t.Fatal("expected per-installation traffic storage")
		}
		spaced, err := parseServerArgs([]string{"-psk", "traffic-test", "-replay-file", " " + custom + " "}, io.Discard)
		if err != nil || spaced.TrafficFile != cfg2.TrafficFile {
			t.Fatal("replay path whitespace changed the traffic store")
		}
		for _, override := range []string{"", custom + ".stats"} {
			withOption, err := parseServerArgs([]string{"-psk", "traffic-test", "-replay-file", custom, "-traffic-file", override}, io.Discard)
			if err != nil || withOption.TrafficFile != override {
				t.Fatalf("traffic file override: %v", err)
			}
		}

		cfgEmpty, err := parseServerArgs([]string{"-psk", "replay-test-psk", "-replay-file", ""}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(-replay-file empty): %v", err)
		}
		if cfgEmpty.ReplayFile != "" {
			t.Fatalf("ReplayFile = %q, want empty", cfgEmpty.ReplayFile)
		}
		if cfgEmpty.TrafficFile != "" {
			t.Fatal("explicitly disabled persistence still selected a traffic file")
		}
	})

	t.Run("creates_file_with_0600_and_fails_on_unwritable_path", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)

		replayPath := filepath.Join(dir, "state.log")
		srv, err := initServer([]string{
			"-listen", "127.0.0.1:0",
			"-psk", "replay-test-psk",
			"-replay-file", replayPath,
		}, io.Discard, log.New(io.Discard, "", 0))
		if err != nil {
			t.Fatalf("initServer with valid -replay-file: %v", err)
		}
		_ = srv.Close()

		info, err := os.Stat(replayPath)
		if err != nil {
			t.Fatalf("Stat replay file: %v", err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("replay file mode = %#o, want 0600", info.Mode().Perm())
		}

		// Directory path must fail startup loudly.
		if srvBad, err := initServer([]string{
			"-listen", "127.0.0.1:0",
			"-psk", "replay-test-psk",
			"-replay-file", dir,
		}, io.Discard, log.New(io.Discard, "", 0)); err == nil {
			_ = srvBad.Close()
			t.Fatal("expected initServer to fail when -replay-file is a directory")
		}

		// Missing parent directory must fail startup loudly.
		if srvBad, err := initServer([]string{
			"-listen", "127.0.0.1:0",
			"-psk", "replay-test-psk",
			"-replay-file", filepath.Join(dir, "missing", "replay.log"),
		}, io.Discard, log.New(io.Discard, "", 0)); err == nil {
			_ = srvBad.Close()
			t.Fatal("expected initServer to fail when -replay-file parent directory is missing")
		}
	})
}

func TestServerCLILogLevelFlag(t *testing.T) {
	cfg, err := parseServerArgs([]string{"-psk", "log-test-psk"}, io.Discard)
	if err != nil {
		t.Fatalf("parseServerArgs(-psk): %v", err)
	}
	if cfg.LogLevel != "info" {
		t.Fatalf("default LogLevel = %q, want info", cfg.LogLevel)
	}

	cfg, err = parseServerArgs([]string{"-psk", "log-test-psk", "-log-level", "DEBUG"}, io.Discard)
	if err != nil {
		t.Fatalf("-log-level DEBUG failed: %v", err)
	}
	if cfg.LogLevel != "debug" {
		t.Fatalf("LogLevel = %q, want debug", cfg.LogLevel)
	}

	for _, bad := range []string{"", "warn", "trace", "error", "verbose"} {
		if _, err := parseServerArgs([]string{"-psk", "log-test-psk", "-log-level", bad}, io.Discard); err == nil {
			t.Fatalf("expected error for invalid -log-level %q", bad)
		}
		if srv, err := initServer([]string{"-listen", "127.0.0.1:0", "-psk", "log-test-psk", "-log-level", bad}, io.Discard, nil); err == nil {
			_ = srv.Close()
			t.Fatalf("expected initServer error for invalid -log-level %q", bad)
		}
	}
}

func TestServerCLIAdminAndPprofFlags(t *testing.T) {
	t.Run("defaults_disabled", func(t *testing.T) {
		cfg, err := parseServerArgs([]string{"-psk", "admin-test-psk"}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(-psk): %v", err)
		}
		if cfg.AdminAddr != "" || cfg.AdminToken != "" || cfg.Pprof {
			t.Fatalf("unexpected admin defaults: addr=%q token=%q pprof=%v", cfg.AdminAddr, cfg.AdminToken, cfg.Pprof)
		}
	})

	t.Run("validation_rejects_pprof_without_admin_and_non_loopback_without_token", func(t *testing.T) {
		for _, args := range [][]string{
			{"-psk", "admin-test-psk", "-pprof"},
			{"-psk", "admin-test-psk", "-admin", ":9090"},
			{"-psk", "admin-test-psk", "-admin", "0.0.0.0:9090"},
			{"-psk", "admin-test-psk", "-admin", "[::]:9090"},
			{"-psk", "admin-test-psk", "-admin", "192.168.1.50:9090"},
		} {
			if _, err := parseServerArgs(args, io.Discard); err == nil {
				t.Fatalf("parseServerArgs(%v) succeeded, want error", args)
			}
		}
	})

	t.Run("loopback_admin_with_token_and_pprof_serves_and_closes", func(t *testing.T) {
		t.Chdir(t.TempDir())
		cfgDir := t.TempDir()
		switch runtime.GOOS {
		case "windows":
			t.Setenv("APPDATA", cfgDir)
		case "darwin":
			t.Setenv("HOME", cfgDir)
		default:
			t.Setenv("XDG_CONFIG_HOME", cfgDir)
		}

		const token = "cli-admin-token-42"
		srv, err := initServer([]string{
			"-listen", "127.0.0.1:0",
			"-psk", "admin-test-psk",
			"-replay-file=",
			"-admin", "127.0.0.1:0",
			"-admin-token", token,
			"-pprof",
		}, io.Discard, log.New(io.Discard, "", 0))
		if err != nil {
			t.Fatalf("initServer: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		closed := false
		defer func() {
			if !closed {
				_ = srv.Close()
			}
		}()

		wantStatePath, err := adminapi.DefaultStatePath(adminapi.ServerStateFile)
		if err != nil {
			t.Fatalf("DefaultStatePath: %v", err)
		}
		st, err := adminapi.ReadRuntimeState(wantStatePath)
		if err != nil {
			t.Fatalf("ReadRuntimeState(%q): %v", wantStatePath, err)
		}
		if st.Token != token || st.AdminAddr != srv.AdminAddr().String() {
			t.Fatalf("unexpected state: %+v", st)
		}

		hc := testutil.AdminTLSClient(t, wantStatePath)
		req, err := http.NewRequest(http.MethodGet, "https://"+srv.AdminAddr().String()+"/api/v1/status", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("GET status: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/status = %d, want 200", resp.StatusCode)
		}

		reqPprofUnauth, err := http.NewRequest(http.MethodGet, "https://"+srv.AdminAddr().String()+"/debug/pprof/", nil)
		if err != nil {
			t.Fatal(err)
		}
		respPprofUnauth, err := hc.Do(reqPprofUnauth)
		if err != nil {
			t.Fatalf("GET pprof unauth: %v", err)
		}
		_ = respPprofUnauth.Body.Close()
		if respPprofUnauth.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET /debug/pprof/ = %d, want 401", respPprofUnauth.StatusCode)
		}

		reqPprof, err := http.NewRequest(http.MethodGet, "https://"+srv.AdminAddr().String()+"/debug/pprof/", nil)
		if err != nil {
			t.Fatal(err)
		}
		reqPprof.Header.Set("Authorization", "Bearer "+token)
		respPprof, err := hc.Do(reqPprof)
		if err != nil {
			t.Fatalf("GET pprof: %v", err)
		}
		_ = respPprof.Body.Close()
		if respPprof.StatusCode != http.StatusOK {
			t.Fatalf("GET /debug/pprof/ = %d, want 200", respPprof.StatusCode)
		}

		reqCmdline, err := http.NewRequest(http.MethodGet, "https://"+srv.AdminAddr().String()+"/debug/pprof/cmdline", nil)
		if err != nil {
			t.Fatal(err)
		}
		reqCmdline.Header.Set("Authorization", "Bearer "+token)
		respCmdline, err := hc.Do(reqCmdline)
		if err != nil {
			t.Fatalf("GET pprof cmdline: %v", err)
		}
		_ = respCmdline.Body.Close()
		if respCmdline.StatusCode != http.StatusNotFound {
			t.Fatalf("GET /debug/pprof/cmdline = %d, want 404", respCmdline.StatusCode)
		}

		_ = srv.Close()
		closed = true
		if _, err := os.Stat(wantStatePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("state file still exists after Close: %v", err)
		}
	})

	t.Run("state_file_flag_overrides_and_run_server_boot_token", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)

		if _, err := parseServerArgs([]string{"-psk", "admin-test-psk", "-admin", "127.0.0.1:0", "-state-file="}, io.Discard); err == nil {
			t.Fatal("loopback admin TLS credentials require protected runtime state")
		}

		customState := filepath.Join(dir, "custom", "server.json")
		sigCh := make(chan os.Signal, 1)
		doneCh := make(chan int, 1)
		var stdout, stderr bytes.Buffer
		go func() {
			doneCh <- runServer([]string{
				"-listen", "127.0.0.1:0",
				"-psk", "admin-test-psk",
				"-replay-file=",
				"-admin", "127.0.0.1:0",
				"-state-file", customState,
			}, &stdout, &stderr, sigCh)
		}()

		var st adminapi.RuntimeState
		deadline := time.Now().Add(3 * time.Second)
		for {
			var rerr error
			st, rerr = adminapi.ReadRuntimeState(customState)
			if rerr == nil {
				break
			}
			if time.Now().After(deadline) {
				sigCh <- os.Interrupt
				<-doneCh
				t.Fatalf("timed out waiting for runtime state file %q (stderr=%s): %v", customState, stderr.String(), rerr)
			}
			time.Sleep(20 * time.Millisecond)
		}
		if len(st.Token) != 64 {
			t.Fatalf("generated boot token length = %d, want 64", len(st.Token))
		}

		// Loopback GET /api/v1/status & /api/v1/logs require per-boot Bearer token.
		hc := testutil.AdminTLSClient(t, customState)
		if respUnauth, uerr := hc.Get("https://" + st.AdminAddr + "/api/v1/status"); uerr != nil {
			t.Fatalf("unauthenticated GET status: %v", uerr)
		} else {
			_ = respUnauth.Body.Close()
			if respUnauth.StatusCode != http.StatusUnauthorized {
				t.Fatalf("unauthenticated GET /api/v1/status = %d, want 401", respUnauth.StatusCode)
			}
		}

		reqStatus, _ := http.NewRequest(http.MethodGet, "https://"+st.AdminAddr+"/api/v1/status", nil)
		reqStatus.Header.Set("Authorization", "Bearer "+st.Token)
		resp, err := hc.Do(reqStatus)
		if err != nil {
			t.Fatalf("GET status: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/status = %d, want 200", resp.StatusCode)
		}

		reqLogs, _ := http.NewRequest(http.MethodGet, "https://"+st.AdminAddr+"/api/v1/logs?since_seq=0", nil)
		reqLogs.Header.Set("Authorization", "Bearer "+st.Token)
		respLogs, err := hc.Do(reqLogs)
		if err != nil {
			t.Fatalf("GET logs: %v", err)
		}
		logsRaw, _ := io.ReadAll(respLogs.Body)
		_ = respLogs.Body.Close()
		if respLogs.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/logs = %d, want 200", respLogs.StatusCode)
		}
		if strings.Contains(string(logsRaw), st.Token) {
			t.Fatalf("logs leaked boot token: %s", logsRaw)
		}
		var parsedLogs []map[string]any
		if err := json.Unmarshal(logsRaw, &parsedLogs); err != nil {
			t.Fatalf("decode logs JSON: %v", err)
		}

		sigCh <- os.Interrupt
		code := <-doneCh
		if code != 0 {
			t.Fatalf("runServer exit code = %d, stderr=%s", code, stderr.String())
		}
		if _, err := os.Stat(customState); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("custom state file still exists after shutdown: %v", err)
		}
	})
}

func TestServerCLIPrintLink(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	pskPath := filepath.Join(dir, "psk")
	if err := securefile.WriteOwnerOnlyFile(pskPath, []byte("print-link-secret\n")); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := runServer([]string{
		"-listen", ":4443",
		"-psk-file", pskPath,
		"-print-link", "64.90.7.239",
	}, &stdout, &stderr, nil)
	if code != 0 {
		t.Fatalf("runServer(-print-link bare host) = %d, stderr=%s", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected clean stderr, got %q", stderr.String())
	}
	uri := strings.TrimSpace(stdout.String())
	parsed, err := proto.ParseConnectionLink(uri)
	if err != nil {
		t.Fatalf("ParseConnectionLink(%q): %v", uri, err)
	}
	if parsed.ServerAddr != "64.90.7.239:4443" || string(parsed.PSK) != "print-link-secret" || len(parsed.CertPins) != 1 {
		t.Fatalf("unexpected parsed link: %+v", parsed)
	}

	// Explicit port and IPv6 bare host work cleanly without opening replay log.
	if _, err := os.Stat(filepath.Join(dir, "rdp-broker-replay.log")); !os.IsNotExist(err) {
		t.Fatalf("-print-link unexpectedly created replay log")
	}
	stdout.Reset()
	code = runServer([]string{
		"-listen", ":3389",
		"-psk-file", pskPath,
		"-print-link", "2001:db8::1",
	}, &stdout, &stderr, nil)
	if code != 0 {
		t.Fatalf("runServer(-print-link ipv6) = %d, stderr=%s", code, stderr.String())
	}
	parsed6, err := proto.ParseConnectionLink(stdout.String())
	if err != nil {
		t.Fatalf("ParseConnectionLink ipv6: %v", err)
	}
	if parsed6.ServerAddr != "[2001:db8::1]:3389" {
		t.Fatalf("ipv6 ServerAddr = %q, want [2001:db8::1]:3389", parsed6.ServerAddr)
	}

	stdout.Reset()
	code = runServer([]string{
		"-listen", ":3389",
		"-psk-file", pskPath,
		"-print-link", "vpn.example.com:8443",
	}, &stdout, &stderr, nil)
	if code != 0 {
		t.Fatalf("runServer(-print-link explicit port) = %d, stderr=%s", code, stderr.String())
	}
	parsedPort, err := proto.ParseConnectionLink(stdout.String())
	if err != nil {
		t.Fatalf("ParseConnectionLink explicit port: %v", err)
	}
	if parsedPort.ServerAddr != "vpn.example.com:8443" {
		t.Fatalf("explicit ServerAddr = %q, want vpn.example.com:8443", parsedPort.ServerAddr)
	}
}

func TestServerCLIVersionFlag(t *testing.T) {
	t.Run("default_dev_metadata_without_side_effects", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)

		var stdout, stderr bytes.Buffer
		code := runServer([]string{"-version"}, &stdout, &stderr, nil)
		if code != 0 {
			t.Fatalf("runServer(-version) exit = %d, want 0; stderr=%s", code, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("expected empty stderr, got %q", stderr.String())
		}
		out := strings.TrimSpace(stdout.String())
		want := "rdp-broker-server dev (commit unknown, built unknown)"
		if out != want {
			t.Fatalf("stdout = %q, want %q", out, want)
		}
		for _, artifact := range []string{"rdp-broker-cert.pem", "rdp-broker-key.pem", "rdp-broker-replay.log"} {
			if _, err := os.Stat(filepath.Join(dir, artifact)); !os.IsNotExist(err) {
				t.Fatalf("-version unexpectedly created %s", artifact)
			}
		}
	})

	t.Run("injected_metadata_ignores_invalid_runtime_flags", func(t *testing.T) {
		origV, origC, origD := version.Version, version.Commit, version.BuildDate
		t.Cleanup(func() {
			version.Version = origV
			version.Commit = origC
			version.BuildDate = origD
		})
		version.Version = "v2.0.1"
		version.Commit = "cafe1234beef"
		version.BuildDate = "2026-12-01T21:00:00Z"

		var stdout, stderr bytes.Buffer
		code := runServer([]string{"-version", "-psk-file", filepath.Join(t.TempDir(), "missing.psk")}, &stdout, &stderr, nil)
		if code != 0 {
			t.Fatalf("runServer(-version) exit = %d, want 0; stderr=%s", code, stderr.String())
		}
		out := strings.TrimSpace(stdout.String())
		want := "rdp-broker-server v2.0.1 (commit cafe1234beef, built 2026-12-01T21:00:00Z)"
		if out != want {
			t.Fatalf("stdout = %q, want %q", out, want)
		}
	})
}

func TestServerCLIHelperProcess(t *testing.T) {
	if os.Getenv("RDP_BROKER_SERVER_CLI_HELPER") != "1" {
		return
	}
	buf := make([]byte, 1)
	_, _ = os.Stdin.Read(buf)
	os.Exit(0)
}

func TestServerCLITUIFlagAndPublicHost(t *testing.T) {
	t.Parallel()

	opts, err := parseServerCLI([]string{"-psk", "tui-test-psk"}, io.Discard)
	if err != nil {
		t.Fatalf("default parseServerCLI failed: %v", err)
	}
	if opts.TUIMode != tui.ModeAuto {
		t.Fatalf("default TUIMode = %q, want %q", opts.TUIMode, tui.ModeAuto)
	}
	if opts.Config.PublicHost != "" {
		t.Fatalf("default PublicHost = %q, want empty", opts.Config.PublicHost)
	}

	for _, tc := range []struct {
		raw  string
		want tui.Mode
	}{
		{"auto", tui.ModeAuto},
		{"ON", tui.ModeOn},
		{" Off ", tui.ModeOff},
	} {
		opts, err := parseServerCLI([]string{"-psk", "tui-test-psk", "-tui", tc.raw, "-public-host", " 203.0.113.10:4443 "}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerCLI(-tui %q) failed: %v", tc.raw, err)
		}
		if opts.TUIMode != tc.want {
			t.Fatalf("-tui %q -> %q, want %q", tc.raw, opts.TUIMode, tc.want)
		}
		if opts.Config.PublicHost != "203.0.113.10:4443" {
			t.Fatalf("PublicHost = %q, want 203.0.113.10:4443", opts.Config.PublicHost)
		}
	}

	for _, bad := range []string{"", "yes", "true", "gui"} {
		if _, err := parseServerCLI([]string{"-psk", "tui-test-psk", "-tui", bad}, io.Discard); err == nil {
			t.Fatalf("expected error for invalid -tui %q", bad)
		}
	}
}

func isolateConfigDirEnv(t *testing.T, dir string) {
	t.Helper()
	switch runtime.GOOS {
	case "windows":
		t.Setenv("APPDATA", dir)
	case "darwin":
		t.Setenv("HOME", dir)
	default:
		t.Setenv("XDG_CONFIG_HOME", dir)
	}
}

func TestServerCLITUIAutoHeadlessOnDispatchAndAttachHint(t *testing.T) {
	t.Run("auto_non_tty_falls_back_to_plain_logs", func(t *testing.T) {
		t.Chdir(t.TempDir())
		isolateConfigDirEnv(t, t.TempDir())

		tuiCalled := false
		deps := serverRunnerDeps{
			runTUI: func(context.Context, tui.ServerBackend, tui.Options) error {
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
		code := runServerWithDeps([]string{
			"-listen", "127.0.0.1:0",
			"-psk", "tui-test-psk",
			"-replay-file=",
			"-tui=auto",
		}, &stdout, &stderr, sigCh, deps)
		if code != 0 {
			t.Fatalf("runServer(-tui=auto) exit = %d, stderr=%s", code, stderr.String())
		}
		if tuiCalled {
			t.Fatal("expected -tui=auto on non-TTY buffers not to launch TUI")
		}
		if !strings.Contains(stderr.String(), "listening on TCP") {
			t.Fatalf("expected plain structured logs on stderr, got:\n%s", stderr.String())
		}
	})

	t.Run("tui_on_launches_tui_suppresses_stderr_and_closes_server", func(t *testing.T) {
		t.Chdir(t.TempDir())
		isolateConfigDirEnv(t, t.TempDir())

		tuiCalled := false
		deps := serverRunnerDeps{
			runTUI: func(_ context.Context, b tui.ServerBackend, _ tui.Options) error {
				tuiCalled = true
				if b == nil || b.LogStore() == nil {
					t.Fatal("expected non-nil ServerBackend and LogStore")
				}
				snap := b.Snapshot()
				if snap.PublicHost != "vpn.example.test" || !snap.LinkAvailable {
					t.Fatalf("unexpected backend snapshot: %+v", snap)
				}
				if err := b.SetLogLevel("debug"); err != nil {
					t.Fatalf("SetLogLevel(debug): %v", err)
				}
				link, err := b.BuildConnectionLink("")
				if err != nil {
					t.Fatalf("BuildConnectionLink: %v", err)
				}
				parsed, err := proto.ParseConnectionLink(link)
				if err != nil || !strings.HasPrefix(parsed.ServerAddr, "vpn.example.test:") {
					t.Fatalf("unexpected generated link %q: %v", link, err)
				}
				return nil
			},
		}

		var stdout, stderr bytes.Buffer
		code := runServerWithDeps([]string{
			"-listen", "127.0.0.1:0",
			"-psk", "tui-test-psk",
			"-public-host", "vpn.example.test",
			"-replay-file=",
			"-tui=on",
		}, &stdout, &stderr, nil, deps)
		if code != 0 {
			t.Fatalf("runServer(-tui=on) exit = %d, stderr=%s", code, stderr.String())
		}
		if !tuiCalled {
			t.Fatal("expected -tui=on to launch TUI")
		}
		if strings.Contains(stderr.String(), "listening on TCP") {
			t.Fatalf("expected plain stderr logs to be suppressed while TUI runs, got:\n%s", stderr.String())
		}
		if !strings.Contains(stderr.String(), "shutting down") {
			t.Fatalf("expected shutdown log on restored stderr after TUI exit, got:\n%s", stderr.String())
		}
	})

	t.Run("live_server_state_file_prints_attach_hint_and_stale_file_proceeds", func(t *testing.T) {
		t.Chdir(t.TempDir())
		cfgDir := t.TempDir()
		isolateConfigDirEnv(t, cfgDir)

		statePath, err := adminapi.DefaultStatePath(adminapi.ServerStateFile)
		if err != nil {
			t.Fatal(err)
		}

		liveCmd := exec.Command(os.Args[0], "-test.run=^TestServerCLIHelperProcess$")
		liveCmd.Env = append(os.Environ(), "RDP_BROKER_SERVER_CLI_HELPER=1")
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
			AdminAddr: "127.0.0.1:19997",
			Token:     "live-server-token",
		})
		if err != nil {
			t.Fatalf("AcquireRuntimeState: %v", err)
		}
		defer func() { _ = liveLease.Release() }()

		var stdout, stderr bytes.Buffer
		t.Setenv("RDP_BROKER_PSK", "")
		code := runServer(nil, &stdout, &stderr, nil)
		if code == 0 {
			t.Fatal("expected non-zero exit when bare server starts alongside live state file without PSK")
		}
		if !strings.Contains(stderr.String(), "rdp-broker-server -attach") || strings.Contains(stderr.String(), "missing PSK") {
			t.Fatalf("expected actionable -attach hint without missing PSK error on bare invocation, got:\n%s", stderr.String())
		}

		// Non-bare launch missing PSK must still report missing PSK rather than masking it with the hint.
		stdout.Reset()
		stderr.Reset()
		code = runServer([]string{"-listen", "127.0.0.1:0"}, &stdout, &stderr, nil)
		if code == 0 {
			t.Fatal("expected non-zero exit for explicit -listen without PSK")
		}
		if !strings.Contains(stderr.String(), "missing PSK") {
			t.Fatalf("expected missing PSK error on explicit -listen launch, got:\n%s", stderr.String())
		}

		stdout.Reset()
		stderr.Reset()
		code = runServer([]string{"-listen", "127.0.0.1:0", "-psk", "attach-hint-psk", "-replay-file=", "-tui=off"}, &stdout, &stderr, nil)
		if code == 0 {
			t.Fatal("expected non-zero exit when live server state file exists")
		}
		if !strings.Contains(stderr.String(), "rdp-broker-server -attach") {
			t.Fatalf("expected actionable -attach hint in stderr, got:\n%s", stderr.String())
		}

		// Once the child exits and lease is released, a fresh server starts cleanly.
		_ = liveLease.Release()
		stopChild()
		sigCh := make(chan os.Signal, 1)
		go func() {
			time.Sleep(80 * time.Millisecond)
			sigCh <- os.Interrupt
		}()
		stdout.Reset()
		stderr.Reset()
		code = runServer([]string{"-listen", "127.0.0.1:0", "-psk", "attach-hint-psk", "-replay-file=", "-tui=off"}, &stdout, &stderr, sigCh)
		if code != 0 {
			t.Fatalf("expected stale state file not to block startup, exit=%d stderr=%s", code, stderr.String())
		}
	})
}

func TestServerCLIUpdateFlag(t *testing.T) {
	t.Run("parses_without_psk_or_cert_and_rejects_print_link_combo", func(t *testing.T) {
		opts, err := parseServerCLI([]string{"-update"}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerCLI(-update): %v", err)
		}
		if !opts.Update {
			t.Fatal("expected opts.Update = true")
		}
		for _, bad := range [][]string{
			{"-update", "-psk-file", filepath.Join(t.TempDir(), "missing.psk")},
			{"-update", "-listen", ":4443"},
			{"-update", "-print-link", "1.2.3.4:3389"},
		} {
			if _, err := parseServerCLI(bad, io.Discard); err == nil {
				t.Fatalf("parseServerCLI(%v) succeeded, want error", bad)
			}
		}
	})

	t.Run("prints_systemctl_restart_hint_after_swap_without_side_effects", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)

		deps := serverRunnerDeps{
			runUpdater: func(ctx context.Context, opts updater.Options, stdout io.Writer, restartHint string) error {
				_, _ = io.WriteString(stdout, "Updated rdp-broker-server from v1.0.0 to v1.3.0 (/usr/local/bin/rdp-broker-server).\n")
				if restartHint != "" {
					_, _ = io.WriteString(stdout, restartHint+"\n")
				}
				return nil
			},
		}

		var stdout, stderr bytes.Buffer
		code := runServerWithDeps([]string{"-update"}, &stdout, &stderr, nil, deps)
		if code != 0 {
			t.Fatalf("runServer(-update) exit = %d, want 0; stderr=%s", code, stderr.String())
		}
		out := stdout.String()
		if !strings.Contains(out, "Updated rdp-broker-server from v1.0.0 to v1.3.0") {
			t.Fatalf("stdout missing update summary:\n%s", out)
		}
		if !strings.Contains(out, "sudo systemctl restart rdp-broker-server") {
			t.Fatalf("stdout missing systemctl restart hint:\n%s", out)
		}
		for _, artifact := range []string{"rdp-broker-cert.pem", "rdp-broker-key.pem", "rdp-broker-replay.log"} {
			if _, err := os.Stat(filepath.Join(dir, artifact)); !os.IsNotExist(err) {
				t.Fatalf("-update unexpectedly created %s", artifact)
			}
		}
	})

	t.Run("returns_nonzero_on_update_error", func(t *testing.T) {
		deps := serverRunnerDeps{
			runUpdater: func(ctx context.Context, opts updater.Options, stdout io.Writer, restartHint string) error {
				return errors.New("permission denied")
			},
		}

		var stdout, stderr bytes.Buffer
		code := runServerWithDeps([]string{"-update"}, &stdout, &stderr, nil, deps)
		if code != 1 {
			t.Fatalf("runServer(-update) exit = %d, want 1", code)
		}
		if !strings.Contains(stderr.String(), "permission denied") {
			t.Fatalf("expected error on stderr, got %q", stderr.String())
		}
	})
}

func TestServerCLIAttachValidationAndAdminTokenPrecedence(t *testing.T) {
	t.Run("rejects_incompatible_flags_with_attach", func(t *testing.T) {
		badCombos := [][]string{
			{"-attach", "-update"},
			{"-attach", "-print-link", "1.2.3.4:3389"},
			{"-attach", "-listen", ":4443"},
			{"-attach", "-public-host", "vpn.example.com"},
			{"-attach", "-fallback", "127.0.0.1:33890"},
			{"-attach", "-psk", "some-psk"},
			{"-attach", "-psk-file", "some.psk"},
			{"-attach", "-cert", "cert.pem", "-key", "key.pem"},
			{"-attach", "-allow-private"},
			{"-attach", "-replay-file", ""},
			{"-attach", "-log-level", "debug"},
			{"-attach", "-pprof"},
			{"-attach", "-tui=off"},
			{"-attach", "-admin="},
			{"-attach", "-state-file="},
		}
		for _, args := range badCombos {
			if _, err := parseServerCLI(args, io.Discard); err == nil {
				t.Fatalf("parseServerCLI(%v) succeeded, want error", args)
			}
		}
	})

	t.Run("admin_token_file_flag_and_env_precedence", func(t *testing.T) {
		t.Setenv("RDP_BROKER_ADMIN_TOKEN", "env-admin-token")
		cfgEnv, err := parseServerArgs([]string{"-psk", "tok-test-psk"}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(env): %v", err)
		}
		if cfgEnv.AdminToken != "env-admin-token" {
			t.Fatalf("AdminToken from env = %q, want env-admin-token", cfgEnv.AdminToken)
		}

		cfgFlag, err := parseServerArgs([]string{"-psk", "tok-test-psk", "-admin-token", "flag-admin-token"}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(-admin-token): %v", err)
		}
		if cfgFlag.AdminToken != "flag-admin-token" {
			t.Fatalf("AdminToken from flag = %q, want flag-admin-token", cfgFlag.AdminToken)
		}

		tokPath := filepath.Join(t.TempDir(), "admin.token")
		if err := securefile.WriteOwnerOnlyFile(tokPath, []byte("file-admin-token\r\n")); err != nil {
			t.Fatal(err)
		}
		cfgFile, err := parseServerArgs([]string{
			"-psk", "tok-test-psk",
			"-admin-token", "flag-admin-token",
			"-admin-token-file", tokPath,
		}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(-admin-token-file): %v", err)
		}
		if cfgFile.AdminToken != "file-admin-token" {
			t.Fatalf("AdminToken from file = %q, want file-admin-token", cfgFile.AdminToken)
		}

		if _, err := parseServerArgs([]string{"-psk", "tok-test-psk", "-admin-token-file", filepath.Join(t.TempDir(), "missing.token")}, io.Discard); err == nil {
			t.Fatal("expected error for missing -admin-token-file")
		}
		emptyTok := filepath.Join(t.TempDir(), "empty.token")
		if err := securefile.WriteOwnerOnlyFile(emptyTok, []byte("  \n")); err != nil {
			t.Fatal(err)
		}
		if _, err := parseServerArgs([]string{"-psk", "tok-test-psk", "-admin-token-file", emptyTok}, io.Discard); err == nil {
			t.Fatal("expected error for whitespace-only -admin-token-file")
		}
	})
}

func TestServerCLIAttachDiscoveryOverridesAndLifecycle(t *testing.T) {
	t.Run("missing_state_file_fails_clearly", func(t *testing.T) {
		isolateConfigDirEnv(t, t.TempDir())

		var stdout, stderr bytes.Buffer
		if code := runServer([]string{"-attach"}, &stdout, &stderr, nil); code != 1 {
			t.Fatalf("runServer(-attach missing state) = %d, want 1", code)
		}
		if !strings.Contains(stderr.String(), "no running server") {
			t.Fatalf("expected clear missing state error, got:\n%s", stderr.String())
		}
	})

	t.Run("zero_flag_attach_discovers_live_server_and_detaches_without_stopping_it", func(t *testing.T) {
		t.Chdir(t.TempDir())
		isolateConfigDirEnv(t, t.TempDir())
		t.Setenv("RDP_BROKER_ADMIN_TOKEN", "")

		statePath, err := adminapi.DefaultStatePath(adminapi.ServerStateFile)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := server.New(server.Config{
			ListenAddr: "127.0.0.1:0",
			PublicHost: "attach.example.test",
			PSK:        []byte("attach-cli-secret-psk"),
			AdminAddr:  "127.0.0.1:0",
			StateFile:  statePath,
			LogLevel:   "info",
		})
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("srv.Start: %v", err)
		}
		defer srv.Close()

		tuiRan := false
		deps := serverRunnerDeps{
			runTUI: func(_ context.Context, b tui.ServerBackend, opts tui.Options) error {
				tuiRan = true
				if !b.AttachMode() {
					t.Fatal("expected b.AttachMode() = true")
				}
				if snap := b.Snapshot(); snap.PublicHost != "attach.example.test" {
					t.Fatalf("Snapshot().PublicHost = %q, want attach.example.test", snap.PublicHost)
				}
				if err := b.SetLogLevel("debug"); err != nil {
					t.Fatalf("remote SetLogLevel(debug): %v", err)
				}
				link, err := b.BuildConnectionLink("")
				if err != nil {
					t.Fatalf("remote BuildConnectionLink: %v", err)
				}
				if parsed, perr := proto.ParseConnectionLink(link); perr != nil || !strings.HasPrefix(parsed.ServerAddr, "attach.example.test:") {
					t.Fatalf("unexpected link %q: %v", link, perr)
				}
				return nil
			},
		}

		var stdout, stderr bytes.Buffer
		code := runServerWithDeps([]string{"-attach"}, &stdout, &stderr, nil, deps)
		if code != 0 {
			t.Fatalf("runServer(-attach) exit = %d, stderr=%s", code, stderr.String())
		}
		if !tuiRan {
			t.Fatal("expected runServerTUI to be called")
		}
		// Server must still be alive and reflect debug level after TUI detached.
		if srv.Status().LogLevel != "debug" {
			t.Fatalf("server LogLevel after detach = %q, want debug", srv.Status().LogLevel)
		}
		if _, err := os.Stat(statePath); err != nil {
			t.Fatalf("server state file missing after detach: %v", err)
		}
	})

	t.Run("explicit_admin_and_token_overrides", func(t *testing.T) {
		t.Chdir(t.TempDir())
		isolateConfigDirEnv(t, t.TempDir())

		const explicitTok = "explicit-override-token-99"
		attachStatePath := filepath.Join(t.TempDir(), adminapi.ServerStateFile)
		srv, err := server.New(server.Config{
			ListenAddr: "127.0.0.1:0",
			PublicHost: "override.example.test",
			PSK:        []byte("override-cli-psk"),
			AdminAddr:  "127.0.0.1:0",
			StateFile:  attachStatePath,
			AdminToken: explicitTok,
		})
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("srv.Start: %v", err)
		}
		defer srv.Close()

		tokPath := filepath.Join(t.TempDir(), "tok.txt")
		if err := securefile.WriteOwnerOnlyFile(tokPath, []byte(explicitTok+"\n")); err != nil {
			t.Fatal(err)
		}

		deps := serverRunnerDeps{
			runTUI: func(_ context.Context, b tui.ServerBackend, opts tui.Options) error {
				if !b.AttachMode() {
					t.Fatal("expected b.AttachMode() = true")
				}
				if snap := b.Snapshot(); snap.PublicHost != "override.example.test" {
					t.Fatalf("Snapshot().PublicHost = %q", snap.PublicHost)
				}
				return b.SetLogLevel("debug")
			},
		}

		var stdout, stderr bytes.Buffer
		t.Setenv("RDP_BROKER_ADMIN_TOKEN", "wrong-env-token")
		code := runServerWithDeps([]string{
			"-attach",
			"-admin", srv.AdminAddr().String(),
			"-state-file", attachStatePath,
			"-admin-cert-pin", srv.CertPin(),
			"-admin-token", "wrong-flag-token",
			"-admin-token-file", tokPath,
		}, &stdout, &stderr, nil, deps)
		if code != 0 {
			t.Fatalf("runServer(-attach -admin -admin-token-file) exit = %d, stderr=%s", code, stderr.String())
		}

		// Bad token fails auth cleanly.
		stdout.Reset()
		stderr.Reset()
		codeBad := runServerWithDeps([]string{
			"-attach",
			"-admin", srv.AdminAddr().String(),
			"-state-file", attachStatePath,
			"-admin-cert-pin", srv.CertPin(),
			"-admin-token", "wrong-flag-token",
		}, &stdout, &stderr, nil, deps)
		if codeBad == 0 {
			t.Fatal("expected non-zero exit for invalid -admin-token on -attach")
		}
	})

	t.Run("initial_attach_auth_error_redacts_token_and_sanitizes_terminal_escapes", func(t *testing.T) {
		const secret = "server-attach-secret-tok"
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "unauthorized \x1b[31m\x1b]52;c;evil\x07 tok="+secret, http.StatusUnauthorized)
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		code := runServer([]string{
			"-attach",
			"-state-file=",
			"-admin", srv.URL,
			"-admin-cert-pin", proto.CertPinFromDER(srv.Certificate().Raw).String(),
			"-admin-token", secret,
		}, &stdout, &stderr, nil)
		if code == 0 {
			t.Fatal("expected non-zero exit on server attach 401")
		}
		errText := stderr.String()
		if strings.Contains(errText, secret) {
			t.Fatalf("initial server attach error leaked admin token: %q", errText)
		}
		for _, esc := range []string{"\x1b[31m", "\x1b]52", "\x07"} {
			if strings.Contains(errText, esc) {
				t.Fatalf("initial server attach error contained raw terminal escape %q: %q", esc, errText)
			}
		}
	})
}

func TestServerCLINoUpdateCheckAndHeadlessZeroRequests(t *testing.T) {
	origVer := version.Version
	version.Version = "v1.0.0"
	t.Cleanup(func() { version.Version = origVer })

	t.Run("parses_no_update_check_foreground_and_attach", func(t *testing.T) {
		fg, err := parseServerCLI([]string{"-psk", "no-update-psk", "-no-update-check"}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerCLI foreground: %v", err)
		}
		if !fg.NoUpdateCheck {
			t.Fatal("expected foreground NoUpdateCheck=true")
		}

		att, err := parseServerCLI([]string{"-attach", "-admin", "127.0.0.1:9090", "-admin-token", "tok", "-no-update-check"}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerCLI attach: %v", err)
		}
		if !att.NoUpdateCheck {
			t.Fatal("expected attach NoUpdateCheck=true")
		}
	})

	t.Run("passes_no_update_check_to_runServerTUI_foreground_and_attach", func(t *testing.T) {
		t.Chdir(t.TempDir())
		isolateConfigDirEnv(t, t.TempDir())

		var seen []bool
		deps := serverRunnerDeps{
			runTUI: func(_ context.Context, _ tui.ServerBackend, opts tui.Options) error {
				seen = append(seen, opts.NoUpdateCheck)
				return nil
			},
		}

		var stdout, stderr bytes.Buffer
		if code := runServerWithDeps([]string{
			"-listen", "127.0.0.1:0",
			"-psk", "no-update-psk",
			"-replay-file=",
			"-tui=on",
			"-no-update-check",
		}, &stdout, &stderr, nil, deps); code != 0 {
			t.Fatalf("foreground runServer exit=%d stderr=%s", code, stderr.String())
		}

		attachStatePath := filepath.Join(t.TempDir(), adminapi.ServerStateFile)
		srv, err := server.New(server.Config{
			ListenAddr: "127.0.0.1:0",
			PublicHost: "attach.example.test",
			PSK:        []byte("attach-no-update-psk"),
			AdminAddr:  "127.0.0.1:0",
			StateFile:  attachStatePath,
			AdminToken: "tok",
		})
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("srv.Start: %v", err)
		}
		defer srv.Close()

		stdout.Reset()
		stderr.Reset()
		if code := runServerWithDeps([]string{
			"-attach",
			"-admin", srv.AdminAddr().String(),
			"-state-file", attachStatePath,
			"-admin-cert-pin", srv.CertPin(),
			"-admin-token", "tok",
			"-no-update-check",
		}, &stdout, &stderr, nil, deps); code != 0 {
			t.Fatalf("attach runServer exit=%d stderr=%s", code, stderr.String())
		}

		if len(seen) != 2 || !seen[0] || !seen[1] {
			t.Fatalf("expected NoUpdateCheck=true for foreground and attach, got %v", seen)
		}
	})

	t.Run("headless_server_makes_zero_github_requests", func(t *testing.T) {
		t.Chdir(t.TempDir())
		isolateConfigDirEnv(t, t.TempDir())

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

		deps := serverRunnerDeps{
			runTUI: func(context.Context, tui.ServerBackend, tui.Options) error {
				t.Fatal("runServerTUI must not be called in headless server mode")
				return nil
			},
			runUpdater: func(context.Context, updater.Options, io.Writer, string) error {
				t.Fatal("runServerUpdater must not be called in headless server mode")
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
			if code := runServerWithDeps([]string{"-listen", "127.0.0.1:0", "-psk", "headless-psk", "-replay-file=", "-tui=off"}, &stdout, &stderr, sigCh, deps); code != 0 {
				t.Fatalf("headless -tui=off exit=%d stderr=%s", code, stderr.String())
			}
		}

		// systemd INVOCATION_ID with -tui=auto
		{
			t.Setenv("INVOCATION_ID", "unit-123")
			sigCh := make(chan os.Signal, 1)
			go func() {
				time.Sleep(80 * time.Millisecond)
				sigCh <- os.Interrupt
			}()
			var stdout, stderr bytes.Buffer
			if code := runServerWithDeps([]string{"-listen", "127.0.0.1:0", "-psk", "headless-psk", "-replay-file=", "-tui=auto"}, &stdout, &stderr, sigCh, deps); code != 0 {
				t.Fatalf("headless INVOCATION_ID exit=%d stderr=%s", code, stderr.String())
			}
		}

		if proxyHits.Load() != 0 {
			t.Fatalf("headless server triggered %d unexpected proxy/GitHub requests", proxyHits.Load())
		}
	})
}

func TestServerCLIAttachRejectsNonLoopbackHTTPAndSupportsPinnedHTTPS(t *testing.T) {
	t.Run("refuses_non_loopback_http_attach_before_dialing", func(t *testing.T) {
		for _, target := range []string{
			"http://127.0.0.1:9090",
			"http://192.0.2.10:9090",
			"http://example.com:9090",
		} {
			var stdout, stderr bytes.Buffer
			code := runServer([]string{
				"-attach",
				"-state-file=",
				"-admin", target,
				"-admin-token", "secret-tok",
			}, &stdout, &stderr, nil)
			if code != 1 {
				t.Fatalf("runServer(-attach -admin %s) = %d, want 1", target, code)
			}
			if !strings.Contains(stderr.String(), "refusing plaintext") {
				t.Fatalf("stderr = %q, want refusing plaintext message", stderr.String())
			}
		}
	})

	t.Run("rejects_admin_cert_pin_without_attach_or_invalid_pin", func(t *testing.T) {
		if _, err := parseServerCLI([]string{"-psk", "some-psk", "-admin-cert-pin", "sha256:" + strings.Repeat("a", 64)}, io.Discard); err == nil {
			t.Fatal("expected error for -admin-cert-pin without -attach")
		}
		if _, err := parseServerCLI([]string{"-attach", "-admin", "https://192.0.2.10:9090", "-admin-cert-pin", "not-a-pin"}, io.Discard); err == nil {
			t.Fatal("expected error for invalid -admin-cert-pin")
		}
	})

	t.Run("attaches_over_pinned_https_from_state_and_explicit_url", func(t *testing.T) {
		isolateConfigDirEnv(t, t.TempDir())
		const tok = "https-attach-token"
		tlsSrv := httptest.NewTLSServer(adminapi.Middleware(adminapi.MiddlewareOptions{
			Token: tok,
		}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/status":
				adminapi.WriteJSON(w, http.StatusOK, server.ServerStatusSnapshot{
					Version:    version.Version,
					ListenAddr: "127.0.0.1:3389",
					PublicHost: "tls-attach.example.test",
					LogLevel:   "info",
				})
			case "/api/v1/logs":
				adminapi.WriteJSON(w, http.StatusOK, []obs.LogEntry{})
			default:
				adminapi.WriteError(w, http.StatusNotFound, "not found")
			}
		})))
		defer tlsSrv.Close()

		pin := proto.CertPinFromDER(tlsSrv.Certificate().Raw).String()
		addr := strings.TrimPrefix(tlsSrv.URL, "https://")
		statePath := filepath.Join(t.TempDir(), adminapi.ServerStateFile)
		lease, err := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
			PID:         os.Getpid(),
			AdminAddr:   addr,
			AdminScheme: "https",
			CertPin:     pin,
			Token:       tok,
			StartedAt:   time.Now().UTC(),
		})
		if err != nil {
			t.Fatalf("AcquireRuntimeState: %v", err)
		}
		defer func() { _ = lease.Release() }()

		var gotHost string
		deps := serverRunnerDeps{
			runTUI: func(ctx context.Context, b tui.ServerBackend, opts tui.Options) error {
				gotHost = b.Snapshot().PublicHost
				return nil
			},
		}

		// 1. State-file discovery with AdminScheme=https & CertPin.
		var stdout, stderr bytes.Buffer
		if code := runServerWithDeps([]string{"-attach", "-state-file", statePath}, &stdout, &stderr, nil, deps); code != 0 {
			t.Fatalf("runServer(-attach -state-file) = %d, stderr=%s", code, stderr.String())
		}
		if gotHost != "tls-attach.example.test" {
			t.Fatalf("PublicHost = %q, want tls-attach.example.test", gotHost)
		}

		// 2. Explicit https:// URL + -admin-cert-pin + -admin-token without state file.
		gotHost = ""
		stdout.Reset()
		stderr.Reset()
		if code := runServerWithDeps([]string{
			"-attach",
			"-state-file=",
			"-admin", tlsSrv.URL,
			"-admin-cert-pin", pin,
			"-admin-token", tok,
		}, &stdout, &stderr, nil, deps); code != 0 {
			t.Fatalf("runServer(-attach https://...) = %d, stderr=%s", code, stderr.String())
		}
		if gotHost != "tls-attach.example.test" {
			t.Fatalf("PublicHost = %q, want tls-attach.example.test", gotHost)
		}

		// 3. Pin provenance: state-discovered pin leaves CertPinExplicit=false; -admin-cert-pin sets CertPinExplicit=true.
		optsState, err := parseServerCLI([]string{"-attach", "-state-file", statePath}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerCLI(state): %v", err)
		}
		rcState, err := resolveAttachRemoteConfig(optsState)
		if err != nil {
			t.Fatalf("resolveAttachRemoteConfig(state): %v", err)
		}
		if rcState.CertPin != pin || rcState.ExplicitCertPin {
			t.Fatalf("state attach config = %+v, want CertPin=%s ExplicitCertPin=false", rcState, pin)
		}

		optsExplicit, err := parseServerCLI([]string{"-attach", "-state-file", statePath, "-admin-cert-pin", pin}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerCLI(explicit): %v", err)
		}
		rcExplicit, err := resolveAttachRemoteConfig(optsExplicit)
		if err != nil {
			t.Fatalf("resolveAttachRemoteConfig(explicit): %v", err)
		}
		if rcExplicit.CertPin != pin || !rcExplicit.ExplicitCertPin {
			t.Fatalf("explicit attach config = %+v, want CertPin=%s ExplicitCertPin=true", rcExplicit, pin)
		}

		// 4. Explicit -admin matching state file passes StateFile for pin rotation while keeping AllowStateReload=false.
		optsExplicitAddr, err := parseServerCLI([]string{"-attach", "-admin", tlsSrv.URL, "-state-file", statePath}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerCLI(explicit-addr): %v", err)
		}
		rcExplicitAddr, err := resolveAttachRemoteConfig(optsExplicitAddr)
		if err != nil {
			t.Fatalf("resolveAttachRemoteConfig(explicit-addr): %v", err)
		}
		if rcExplicitAddr.StateFile != statePath || rcExplicitAddr.AllowStateReload || rcExplicitAddr.CertPin != pin || rcExplicitAddr.ExplicitCertPin {
			t.Fatalf("explicit-addr attach config = %+v, want StateFile=%q AllowStateReload=false CertPin=%s ExplicitCertPin=false", rcExplicitAddr, statePath, pin)
		}

		// 5. Mismatched -admin-cert-pin fails closed before launching the TUI.
		stdout.Reset()
		stderr.Reset()
		wrongPin := "sha256:" + strings.Repeat("0", 64)
		tuiCalled := false
		failDeps := serverRunnerDeps{
			runTUI: func(context.Context, tui.ServerBackend, tui.Options) error {
				tuiCalled = true
				return nil
			},
		}
		if code := runServerWithDeps([]string{
			"-attach",
			"-state-file=",
			"-admin", tlsSrv.URL,
			"-admin-cert-pin", wrongPin,
			"-admin-token", tok,
		}, &stdout, &stderr, nil, failDeps); code == 0 || tuiCalled {
			t.Fatalf("mismatched pin attach: code=%d tuiCalled=%v stderr=%s", code, tuiCalled, stderr.String())
		}
	})
}

func TestServerStaleStateFileWithLiveNonOwnerPID(t *testing.T) {
	t.Chdir(t.TempDir())
	isolateConfigDirEnv(t, t.TempDir())
	t.Setenv("RDP_BROKER_PSK", "")
	t.Setenv("RDP_BROKER_ADMIN_TOKEN", "")

	statePath, err := adminapi.DefaultStatePath(adminapi.ServerStateFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}

	// Start a real live helper process that does NOT hold <statePath>.lock.
	nonOwnerCmd := exec.Command(os.Args[0], "-test.run=^TestServerCLIHelperProcess$")
	nonOwnerCmd.Env = append(os.Environ(), "RDP_BROKER_SERVER_CLI_HELPER=1")
	stdinPipe, err := nonOwnerCmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := nonOwnerCmd.Start(); err != nil {
		t.Fatalf("start helper child: %v", err)
	}
	defer func() {
		_ = stdinPipe.Close()
		_ = nonOwnerCmd.Wait()
	}()

	// Dummy HTTP server to verify -attach does NOT dial the recorded address when stale.
	var attachDialHits atomic.Int32
	dummyAdmin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attachDialHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer dummyAdmin.Close()
	dummyAddr := strings.TrimPrefix(dummyAdmin.URL, "http://")

	staleBytes, err := json.Marshal(adminapi.RuntimeState{
		PID:       nonOwnerCmd.Process.Pid,
		AdminAddr: dummyAddr,
		Token:     "stale-non-owner-token",
		StartedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteOwnerOnlyFile(statePath, staleBytes); err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteOwnerOnlyFile(statePath+".lock", nil); err != nil {
		t.Fatal(err)
	}

	// 1. server -attach must reject the stale state file with matching
	//    "no running daemon / removed stale runtime state file" output
	//    and must not dial the recorded admin address or launch the TUI.
	deps := serverRunnerDeps{
		runTUI: func(context.Context, tui.ServerBackend, tui.Options) error {
			return errors.New("unexpected TUI launch on stale attach")
		},
	}
	var stdout, stderr bytes.Buffer
	if code := runServerWithDeps([]string{"-attach"}, &stdout, &stderr, nil, deps); code != 1 {
		t.Fatalf("runServer(-attach stale live PID) = %d, want 1; stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "no running daemon / removed stale runtime state file") {
		t.Fatalf("expected 'no running daemon / removed stale runtime state file' on stderr, got:\n%s", stderr.String())
	}
	if attachDialHits.Load() != 0 {
		t.Fatalf("expected -attach not to dial recorded addr on stale state, got %d hits", attachDialHits.Load())
	}
	if _, serr := os.Stat(statePath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected stale state file cleaned up, stat err = %v", serr)
	}
	if _, serr := os.Stat(statePath + ".lock"); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected stale lock file cleaned up, stat err = %v", serr)
	}

	// 2. Explicit -admin attach must not adopt token or StateFile from a stale state file
	//    even when the stale state file records os.Getpid() and matching AdminAddr.
	selfStaleBytes, err := json.Marshal(adminapi.RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: dummyAddr,
		Token:     "stale-self-token",
		StartedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteOwnerOnlyFile(statePath, selfStaleBytes); err != nil {
		t.Fatal(err)
	}
	optsExplicit, err := parseServerCLI([]string{"-attach", "-admin", dummyAddr}, io.Discard)
	if err != nil {
		t.Fatalf("parseServerCLI(-attach -admin): %v", err)
	}
	rcExplicit, err := resolveAttachRemoteConfig(optsExplicit)
	if err != nil {
		t.Fatalf("resolveAttachRemoteConfig(-attach -admin): %v", err)
	}
	if rcExplicit.Token != "" || rcExplicit.StateFile != "" {
		t.Fatalf("expected explicit -admin attach not to adopt stale state file, got %+v", rcExplicit)
	}

	// 3. Bare start must NOT print the -attach hint when no process holds the lock.
	if err := securefile.WriteOwnerOnlyFile(statePath, staleBytes); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runServer(nil, &stdout, &stderr, nil); code == 0 {
		t.Fatal("expected bare invocation without PSK to exit non-zero")
	}
	if strings.Contains(stderr.String(), "rdp-broker-server -attach") {
		t.Fatalf("stale state file with live non-owner PID triggered -attach hint:\n%s", stderr.String())
	}

	// 4. Flagged server start must succeed cleanly despite stale state file with live non-owner PID.
	sigCh := make(chan os.Signal, 1)
	go func() {
		time.Sleep(80 * time.Millisecond)
		sigCh <- os.Interrupt
	}()
	stdout.Reset()
	stderr.Reset()
	if code := runServer([]string{"-listen", "127.0.0.1:0", "-psk", "stale-non-owner-psk", "-replay-file=", "-tui=off"}, &stdout, &stderr, sigCh); code != 0 {
		t.Fatalf("expected server to start cleanly despite stale live non-owner PID, exit=%d stderr=%s", code, stderr.String())
	}

	// 5. While a real lock holder holds AcquireRuntimeState, bare and flagged server start
	//    must still print the -attach hint and exit non-zero.
	liveLease, err := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
		PID:       nonOwnerCmd.Process.Pid,
		AdminAddr: "127.0.0.1:19996",
		Token:     "real-owner-token",
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState: %v", err)
	}
	defer func() { _ = liveLease.Release() }()

	stdout.Reset()
	stderr.Reset()
	if code := runServer(nil, &stdout, &stderr, nil); code == 0 {
		t.Fatal("expected non-zero exit for bare start while real lock holder exists")
	}
	if !strings.Contains(stderr.String(), "rdp-broker-server -attach") {
		t.Fatalf("expected -attach hint on bare start while lock held, got:\n%s", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runServer([]string{"-listen", "127.0.0.1:0", "-psk", "stale-non-owner-psk", "-replay-file=", "-tui=off"}, &stdout, &stderr, nil); code == 0 {
		t.Fatal("expected non-zero exit for flagged start while real lock holder exists")
	}
	if !strings.Contains(stderr.String(), "rdp-broker-server -attach") {
		t.Fatalf("expected -attach hint on flagged start while lock held, got:\n%s", stderr.String())
	}
}

func TestServerCLIRejectsEmptyPrintLinkAndUpdateFlagCombos(t *testing.T) {
	t.Parallel()

	if _, err := parseServerCLI([]string{"-psk", "test-psk", "-print-link", "   "}, io.Discard); err == nil {
		t.Fatal("expected whitespace-only -print-link to be rejected")
	}
	for _, bad := range [][]string{
		{"-update", "-admin", "127.0.0.1:9090"},
		{"-update", "-tui=off"},
		{"-psk", "test-psk", "-print-link", "1.2.3.4", "-admin", "127.0.0.1:9090"},
		{"-psk", "test-psk", "-print-link", "1.2.3.4", "-tui=on"},
		{"-psk", "test-psk", "-print-link", "1.2.3.4", "-admin-cert-pin", "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"-psk", "test-psk", "-print-link", "1.2.3.4", "-admin-cert-pin="},
	} {
		if _, err := parseServerCLI(bad, io.Discard); err == nil {
			t.Fatalf("parseServerCLI(%v) succeeded, want error", bad)
		}
	}
}

func TestServerCLIStartFailureClosesReplayFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	replayPath := filepath.Join(dir, "replay.log")
	statePath := filepath.Join(dir, "server-daemon.json")
	var stdout, stderr bytes.Buffer
	code := runServer([]string{
		"-listen", ln.Addr().String(),
		"-psk", "test-start-failure-psk",
		"-replay-file", replayPath,
		"-state-file", statePath,
		"-tui=off",
	}, &stdout, &stderr, nil)
	if code == 0 {
		t.Fatalf("expected non-zero exit when listen address %s is already bound", ln.Addr().String())
	}
	// On Windows an unclosed replay file handle rejects os.Remove with sharing violation.
	if err := os.Remove(replayPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected replay file handle to be closed on failed Start(), os.Remove(%q) = %v", replayPath, err)
	}
}

func TestServerCLISanitizesFlagAndStartupSecrets(t *testing.T) {
	const leakPSK = "server-flag-secret-psk"
	const leakTok = "server-flag-secret-tok"
	t.Setenv("RDP_BROKER_PSK", "")
	t.Setenv("RDP_BROKER_ADMIN_TOKEN", "")

	var flagOut bytes.Buffer
	if _, err := parseServerCLI([]string{"-psk", leakPSK, "-admin-token", leakTok, "-unknown-flag"}, &flagOut); err == nil {
		t.Fatal("expected parse error for -unknown-flag")
	}
	if strings.Contains(flagOut.String(), leakPSK) || strings.Contains(flagOut.String(), leakTok) {
		t.Fatalf("server flag output leaked secrets:\n%s", flagOut.String())
	}

	var out, errBuf bytes.Buffer
	if code := runServer([]string{"-psk", leakPSK, "-admin", "http://198.51.100.10:9090", "-admin-token", leakTok, "-tui=off"}, &out, &errBuf, nil); code == 0 {
		t.Fatal("expected startup error")
	}
	if strings.Contains(errBuf.String(), leakPSK) || strings.Contains(errBuf.String(), leakTok) {
		t.Fatalf("server startup stderr leaked secrets:\n%s", errBuf.String())
	}
}
