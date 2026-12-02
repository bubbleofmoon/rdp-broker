package server

import (
	"bytes"
	"log"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestServerConfigSlowlorisBoundsValidation(t *testing.T) {
	valid := []Config{
		{PSK: []byte("psk")},
		{
			PSK:                 []byte("psk"),
			MaxPendingConns:     1,
			MaxFallbackConns:    1,
			MaxActiveSessions:   4,
			FallbackIdleTimeout: 100 * time.Millisecond,
		},
		{
			PSK:                 []byte("psk"),
			MaxPendingConns:     64,
			MaxFallbackConns:    128,
			FallbackIdleTimeout: 5 * time.Minute,
		},
		{PSK: []byte("psk"), AdminAddr: "127.0.0.1:0"},
		{PSK: []byte("psk"), AdminAddr: "[::1]:9090"},
		{PSK: []byte("psk"), AdminAddr: "localhost:9090", Pprof: true},
		{PSK: []byte("psk"), AdminAddr: "0.0.0.0:9090", AdminToken: "secret-admin-token", Pprof: true},
		{PSK: []byte("psk"), CertFile: "cert.pem", KeyFile: "cert.pem"},
		{PSK: []byte("psk"), CertFile: "./cert.pem", KeyFile: "cert.pem"},
	}
	for i, cfg := range valid {
		if err := cfg.Validate(); err != nil {
			t.Fatalf("valid case %d (%+v): Validate() = %v", i, cfg, err)
		}
	}

	invalid := []struct {
		name string
		cfg  Config
	}{
		{name: "negative_max_pending_conns", cfg: Config{PSK: []byte("psk"), MaxPendingConns: -1}},
		{name: "negative_max_fallback_conns", cfg: Config{PSK: []byte("psk"), MaxFallbackConns: -1}},
		{name: "negative_max_active_sessions", cfg: Config{PSK: []byte("psk"), MaxActiveSessions: -1}},
		{name: "negative_fallback_idle_timeout", cfg: Config{PSK: []byte("psk"), FallbackIdleTimeout: -time.Second}},
		{name: "cert_without_key", cfg: Config{PSK: []byte("psk"), CertFile: "cert.pem"}},
		{name: "key_without_cert", cfg: Config{PSK: []byte("psk"), KeyFile: "key.pem"}},
		{name: "autocert_without_autokey", cfg: Config{PSK: []byte("psk"), AutoCertFile: "cert.pem"}},
		{name: "autokey_without_autocert", cfg: Config{PSK: []byte("psk"), AutoKeyFile: "key.pem"}},
		{name: "autocert_equals_autokey", cfg: Config{PSK: []byte("psk"), AutoCertFile: "cert.pem", AutoKeyFile: "cert.pem"}},
		{name: "autokey_collides_with_cert_lock", cfg: Config{PSK: []byte("psk"), AutoCertFile: "cert.pem", AutoKeyFile: "cert.pem.lock"}},
		{name: "autokey_collides_with_cert_lock_unclean", cfg: Config{PSK: []byte("psk"), AutoCertFile: "./cert.pem", AutoKeyFile: "cert.pem.lock"}},
		{name: "invalid_log_level", cfg: Config{PSK: []byte("psk"), LogLevel: "warn"}},
		{name: "pprof_without_admin", cfg: Config{PSK: []byte("psk"), Pprof: true}},
		{name: "admin_non_loopback_colon_without_token", cfg: Config{PSK: []byte("psk"), AdminAddr: ":9090"}},
		{name: "admin_non_loopback_all_v4_without_token", cfg: Config{PSK: []byte("psk"), AdminAddr: "0.0.0.0:9090"}},
		{name: "admin_non_loopback_all_v6_without_token", cfg: Config{PSK: []byte("psk"), AdminAddr: "[::]:9090"}},
		{name: "admin_non_loopback_lan_without_token", cfg: Config{PSK: []byte("psk"), AdminAddr: "192.168.1.10:9090"}},
		{name: "admin_non_loopback_host_without_token", cfg: Config{PSK: []byte("psk"), AdminAddr: "admin.example:9090"}},
		{name: "admin_whitespace_token_non_loopback", cfg: Config{PSK: []byte("psk"), AdminAddr: "0.0.0.0:9090", AdminToken: "   "}},
		{name: "admin_invalid_addr_no_port", cfg: Config{PSK: []byte("psk"), AdminAddr: "127.0.0.1"}},
		{name: "admin_invalid_port", cfg: Config{PSK: []byte("psk"), AdminAddr: "127.0.0.1:99999"}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err == nil {
				t.Fatalf("Validate() succeeded for %s (%+v), want error", tc.name, tc.cfg)
			}
			if _, err := New(tc.cfg); err == nil {
				t.Fatalf("New() succeeded for %s (%+v), want error", tc.name, tc.cfg)
			}
		})
	}
}

type syncServerLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *syncServerLogBuf) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *syncServerLogBuf) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func TestServerLogStoreLevelAndSecretRedaction(t *testing.T) {
	t.Chdir(t.TempDir())

	infoBuf := &syncServerLogBuf{}
	srvInfo, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte("server-secret-psk-123"),
		LogLevel:   "info",
		Logger:     log.New(infoBuf, "", 0),
	})
	if err != nil {
		t.Fatalf("New(info): %v", err)
	}
	defer srvInfo.Close()
	if err := srvInfo.Start(); err != nil {
		t.Fatalf("Start(info): %v", err)
	}
	_ = srvInfo.Close()

	if srvInfo.LogStore() == nil {
		t.Fatal("srvInfo.LogStore() = nil")
	}
	for _, e := range srvInfo.LogStore().Entries() {
		if e.Level == "DEBUG" {
			t.Fatalf("unexpected DEBUG entry at info level: %+v", e)
		}
	}
	if !strings.Contains(infoBuf.String(), "cert_pin="+srvInfo.CertPin()) {
		t.Fatalf("legacy Logger buffer missing cert_pin=%s:\n%s", srvInfo.CertPin(), infoBuf.String())
	}

	dbgBuf := &syncServerLogBuf{}
	srvDbg, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte("server-secret-psk-123"),
		LogLevel:   "debug",
		Logger:     log.New(dbgBuf, "", 0),
	})
	if err != nil {
		t.Fatalf("New(debug): %v", err)
	}
	defer srvDbg.Close()
	if err := srvDbg.Start(); err != nil {
		t.Fatalf("Start(debug): %v", err)
	}
	srvDbg.LogStore().Logger("server").Debug("secret probe", "psk", "server-secret-psk-123")
	_ = srvDbg.Close()

	var sawDebug bool
	for _, e := range srvDbg.LogStore().Entries() {
		if e.Level == "DEBUG" {
			sawDebug = true
		}
		if strings.Contains(e.FormatPlain(), "server-secret-psk-123") {
			t.Fatalf("LogStore leaked PSK: %+v", e)
		}
	}
	if !sawDebug {
		t.Fatal("expected DEBUG entries when LogLevel=debug")
	}
}
