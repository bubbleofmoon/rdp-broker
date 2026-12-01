package main

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

func TestServerCLIAutoCertPersistenceAndRestartReuse(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	var logBuf1 bytes.Buffer
	srv1, err := initServer([]string{"-listen", "127.0.0.1:0"}, io.Discard, log.New(&logBuf1, "", 0))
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
	srv2, err := initServer([]string{"-listen", "127.0.0.1:0"}, io.Discard, log.New(&logBuf2, "", 0))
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
	seedSrv, err := initServer([]string{"-listen", "127.0.0.1:0"}, io.Discard, log.New(io.Discard, "", 0))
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
		"-cert", filepath.Join(dir, "nope.pem"),
		"-key", filepath.Join(dir, "nope.key"),
	}, io.Discard, log.New(io.Discard, "", 0)); err == nil {
		t.Fatal("expected error for missing explicit -cert/-key")
	}
	if _, err := os.Stat(filepath.Join(dir, "rdp-broker-cert.pem")); !os.IsNotExist(err) {
		t.Fatalf("auto cert was created after missing explicit cert/key error")
	}

	// Half-pair (-cert only, -key only) must fail loudly at arg validation.
	if _, err := parseServerArgs([]string{"-cert", seedCert}, io.Discard); err == nil {
		t.Fatal("expected error when only -cert is provided to parseServerArgs")
	}
	if _, err := parseServerArgs([]string{"-key", seedKey}, io.Discard); err == nil {
		t.Fatal("expected error when only -key is provided to parseServerArgs")
	}
	if _, err := initServer([]string{"-cert", seedCert}, io.Discard, log.New(io.Discard, "", 0)); err == nil {
		t.Fatal("expected error when only -cert is provided")
	}
	if _, err := initServer([]string{"-key", seedKey}, io.Discard, log.New(io.Discard, "", 0)); err == nil {
		t.Fatal("expected error when only -key is provided")
	}

	// Valid explicit pair works and exposes matching CertPin.
	srv, err := initServer([]string{
		"-listen", "127.0.0.1:0",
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
	t.Run("default_allow_private_false_and_dev_psk", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "")
		cfg, err := parseServerArgs(nil, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(nil): %v", err)
		}
		if cfg.AllowPrivate {
			t.Fatal("default AllowPrivate = true, want false")
		}
		if string(cfg.PSK) != "change-this-super-secret-key" {
			t.Fatalf("default PSK = %q", cfg.PSK)
		}
	})

	t.Run("allow_private_flag", func(t *testing.T) {
		cfg, err := parseServerArgs([]string{"-allow-private"}, io.Discard)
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

		cfg, err = parseServerArgs([]string{"-psk", "change-this-super-secret-key"}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(-psk default): %v", err)
		}
		if string(cfg.PSK) != "env-server-psk" {
			t.Fatalf("explicit default -psk PSK = %q, want env-server-psk", cfg.PSK)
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
		if err := os.WriteFile(pskPath, []byte("file-server-psk\r\n"), 0o600); err != nil {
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
		if err := os.WriteFile(emptyPath, []byte("  \n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := parseServerArgs([]string{"-psk-file", emptyPath}, io.Discard); err == nil {
			t.Fatal("expected error for whitespace-only -psk-file")
		}
	})
}

func TestServerCLIReplayFileFlagAndStartupErrors(t *testing.T) {
	t.Run("default_and_explicit_flags", func(t *testing.T) {
		cfg, err := parseServerArgs(nil, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(nil): %v", err)
		}
		if cfg.ReplayFile != "./rdp-broker-replay.log" {
			t.Fatalf("default ReplayFile = %q, want ./rdp-broker-replay.log", cfg.ReplayFile)
		}

		custom := filepath.Join(t.TempDir(), "custom-replay.log")
		cfg2, err := parseServerArgs([]string{"-replay-file", custom}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(-replay-file): %v", err)
		}
		if cfg2.ReplayFile != custom {
			t.Fatalf("ReplayFile = %q, want %q", cfg2.ReplayFile, custom)
		}

		cfgEmpty, err := parseServerArgs([]string{"-replay-file", ""}, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(-replay-file empty): %v", err)
		}
		if cfgEmpty.ReplayFile != "" {
			t.Fatalf("ReplayFile = %q, want empty", cfgEmpty.ReplayFile)
		}
	})

	t.Run("creates_file_with_0600_and_fails_on_unwritable_path", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)

		replayPath := filepath.Join(dir, "state.log")
		srv, err := initServer([]string{
			"-listen", "127.0.0.1:0",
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
			"-replay-file", dir,
		}, io.Discard, log.New(io.Discard, "", 0)); err == nil {
			_ = srvBad.Close()
			t.Fatal("expected initServer to fail when -replay-file is a directory")
		}

		// Missing parent directory must fail startup loudly.
		if srvBad, err := initServer([]string{
			"-listen", "127.0.0.1:0",
			"-replay-file", filepath.Join(dir, "missing", "replay.log"),
		}, io.Discard, log.New(io.Discard, "", 0)); err == nil {
			_ = srvBad.Close()
			t.Fatal("expected initServer to fail when -replay-file parent directory is missing")
		}
	})
}

func TestServerCLILogLevelFlag(t *testing.T) {
	cfg, err := parseServerArgs(nil, io.Discard)
	if err != nil {
		t.Fatalf("parseServerArgs(nil): %v", err)
	}
	if cfg.LogLevel != "info" {
		t.Fatalf("default LogLevel = %q, want info", cfg.LogLevel)
	}

	cfg, err = parseServerArgs([]string{"-log-level", "DEBUG"}, io.Discard)
	if err != nil {
		t.Fatalf("-log-level DEBUG failed: %v", err)
	}
	if cfg.LogLevel != "debug" {
		t.Fatalf("LogLevel = %q, want debug", cfg.LogLevel)
	}

	for _, bad := range []string{"", "warn", "trace", "error", "verbose"} {
		if _, err := parseServerArgs([]string{"-log-level", bad}, io.Discard); err == nil {
			t.Fatalf("expected error for invalid -log-level %q", bad)
		}
		if srv, err := initServer([]string{"-listen", "127.0.0.1:0", "-log-level", bad}, io.Discard, nil); err == nil {
			_ = srv.Close()
			t.Fatalf("expected initServer error for invalid -log-level %q", bad)
		}
	}
}

func TestServerCLIAdminAndPprofFlags(t *testing.T) {
	t.Run("defaults_disabled", func(t *testing.T) {
		cfg, err := parseServerArgs(nil, io.Discard)
		if err != nil {
			t.Fatalf("parseServerArgs(nil): %v", err)
		}
		if cfg.AdminAddr != "" || cfg.AdminToken != "" || cfg.Pprof {
			t.Fatalf("unexpected admin defaults: addr=%q token=%q pprof=%v", cfg.AdminAddr, cfg.AdminToken, cfg.Pprof)
		}
	})

	t.Run("validation_rejects_pprof_without_admin_and_non_loopback_without_token", func(t *testing.T) {
		for _, args := range [][]string{
			{"-pprof"},
			{"-admin", ":9090"},
			{"-admin", "0.0.0.0:9090"},
			{"-admin", "[::]:9090"},
			{"-admin", "192.168.1.50:9090"},
		} {
			if _, err := parseServerArgs(args, io.Discard); err == nil {
				t.Fatalf("parseServerArgs(%v) succeeded, want error", args)
			}
		}
	})

	t.Run("loopback_admin_with_token_and_pprof_serves_and_closes", func(t *testing.T) {
		t.Chdir(t.TempDir())
		const token = "cli-admin-token-42"
		srv, err := initServer([]string{
			"-listen", "127.0.0.1:0",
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
		defer srv.Close()

		req, err := http.NewRequest(http.MethodGet, "http://"+srv.AdminAddr().String()+"/api/v1/status", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := (&http.Client{}).Do(req)
		if err != nil {
			t.Fatalf("GET status: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/status = %d, want 200", resp.StatusCode)
		}

		reqPprof, err := http.NewRequest(http.MethodGet, "http://"+srv.AdminAddr().String()+"/debug/pprof/", nil)
		if err != nil {
			t.Fatal(err)
		}
		reqPprof.Header.Set("Authorization", "Bearer "+token)
		respPprof, err := (&http.Client{}).Do(reqPprof)
		if err != nil {
			t.Fatalf("GET pprof: %v", err)
		}
		_ = respPprof.Body.Close()
		if respPprof.StatusCode != http.StatusOK {
			t.Fatalf("GET /debug/pprof/ = %d, want 200", respPprof.StatusCode)
		}
	})
}

func TestServerCLIPrintLink(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	pskPath := filepath.Join(dir, "psk")
	if err := os.WriteFile(pskPath, []byte("print-link-secret\n"), 0o600); err != nil {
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
