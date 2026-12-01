package server

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

func doAdminReq(t *testing.T, method, url, hostOverride, bearer string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatalf("NewRequest(%s %s): %v", method, url, err)
	}
	if hostOverride != "" {
		req.Host = hostOverride
	}
	if bearer != "" {
		req.Header.Set("Authorization", bearer)
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("Do(%s %s): %v", method, url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return resp, string(body)
}

func TestServerAdminLoopbackEndpointsHostCheckAndPprofGating(t *testing.T) {
	t.Parallel()
	const secretPSK = "super-secret-psk-admin-test-01"

	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte(secretPSK),
		AdminAddr:  "127.0.0.1:0",
		LogLevel:   "debug",
		Pprof:      false,
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	if srv.AdminAddr() == nil {
		t.Fatal("AdminAddr() = nil")
	}
	base := "http://" + srv.AdminAddr().String()

	// Emit a debug log and a log that attempts to pass PSK to verify redaction.
	srv.LogStore().Logger("server").Debug("admin test debug marker", "psk", secretPSK)

	// 1. GET /api/v1/status succeeds on loopback Host without token.
	resp, body := doAdminReq(t, http.MethodGet, base+"/api/v1/status", "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/status = %d, want 200; body=%s", resp.StatusCode, body)
	}
	if strings.Contains(body, secretPSK) || strings.Contains(body, "PRIVATE KEY") {
		t.Fatalf("status response leaked secret: %s", body)
	}
	var snap ServerStatusSnapshot
	if err := json.Unmarshal([]byte(body), &snap); err != nil {
		t.Fatalf("decode status JSON: %v\nbody=%s", err, body)
	}
	if snap.CertPin != srv.CertPin() {
		t.Fatalf("status CertPin = %q, want %q", snap.CertPin, srv.CertPin())
	}
	if snap.ListenAddr != srv.Addr().String() {
		t.Fatalf("status ListenAddr = %q, want %q", snap.ListenAddr, srv.Addr().String())
	}

	// 2. GET /api/v1/logs returns JSON array, supports level & limit, and redacts PSK.
	resp, body = doAdminReq(t, http.MethodGet, base+"/api/v1/logs", "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/logs = %d, want 200", resp.StatusCode)
	}
	if strings.Contains(body, secretPSK) {
		t.Fatalf("logs response leaked PSK: %s", body)
	}
	var allLogs []obs.LogEntry
	if err := json.Unmarshal([]byte(body), &allLogs); err != nil {
		t.Fatalf("decode logs JSON: %v", err)
	}
	if len(allLogs) == 0 {
		t.Fatal("expected non-empty log entries")
	}

	resp, body = doAdminReq(t, http.MethodGet, base+"/api/v1/logs?level=info&limit=1", "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/logs?level=info&limit=1 = %d", resp.StatusCode)
	}
	var filtered []obs.LogEntry
	if err := json.Unmarshal([]byte(body), &filtered); err != nil {
		t.Fatalf("decode filtered logs: %v", err)
	}
	if len(filtered) != 1 || filtered[0].Level == "DEBUG" {
		t.Fatalf("filtered logs = %+v, want 1 non-DEBUG entry", filtered)
	}

	resp, _ = doAdminReq(t, http.MethodGet, base+"/api/v1/logs?limit=-1", "", "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("negative limit status = %d, want 400", resp.StatusCode)
	}
	resp, _ = doAdminReq(t, http.MethodGet, base+"/api/v1/logs?level=bogus", "", "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid level status = %d, want 400", resp.StatusCode)
	}

	// 3. Read-only method enforcement: POST/PUT/DELETE rejected with 405.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		resp, _ = doAdminReq(t, method, base+"/api/v1/status", "", "")
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s /api/v1/status = %d, want 405", method, resp.StatusCode)
		}
		resp, _ = doAdminReq(t, method, base+"/api/v1/logs", "", "")
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s /api/v1/logs = %d, want 405", method, resp.StatusCode)
		}
	}

	// 4. Loopback Host validation rejects DNS-rebinding Host headers, accepts localhost/127.0.0.1/[::1].
	for _, goodHost := range []string{"localhost:9090", "localhost", "127.0.0.1:9090", "[::1]:9090"} {
		resp, _ = doAdminReq(t, http.MethodGet, base+"/api/v1/status", goodHost, "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("goodHost %q = %d, want 200", goodHost, resp.StatusCode)
		}
	}
	for _, badHost := range []string{"evil.example:9090", "192.168.1.5:9090", "10.0.0.1"} {
		resp, _ = doAdminReq(t, http.MethodGet, base+"/api/v1/status", badHost, "")
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("badHost %q = %d, want 403", badHost, resp.StatusCode)
		}
	}

	// 5. /debug/pprof/ must return 404 when Pprof=false.
	for _, path := range []string{"/debug/pprof/", "/debug/pprof/goroutine", "/debug/pprof/cmdline"} {
		resp, _ = doAdminReq(t, http.MethodGet, base+path, "", "")
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s with Pprof=false = %d, want 404", path, resp.StatusCode)
		}
	}
}

func TestServerAdminTokenAuthAndPprofEnabled(t *testing.T) {
	t.Parallel()
	const token = "adm-token-constant-time-9876"

	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte("psk-auth-pprof"),
		AdminAddr:  "127.0.0.1:0",
		AdminToken: token,
		Pprof:      true,
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	base := "http://" + srv.AdminAddr().String()

	// Missing / wrong bearer token rejected with 401 across status, logs, and pprof.
	for _, path := range []string{"/api/v1/status", "/api/v1/logs", "/debug/pprof/"} {
		for _, auth := range []string{"", "Basic dXNlcjpwYXNz", "Bearer wrong-token", "Bearer " + token[:len(token)-1]} {
			resp, _ := doAdminReq(t, http.MethodGet, base+path, "", auth)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("GET %s with auth=%q = %d, want 401", path, auth, resp.StatusCode)
			}
		}
	}

	// Valid Bearer token succeeds for status, logs, and /debug/pprof/.
	resp, _ := doAdminReq(t, http.MethodGet, base+"/api/v1/status", "", "Bearer "+token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/status with valid token = %d, want 200", resp.StatusCode)
	}
	resp, body := doAdminReq(t, http.MethodGet, base+"/debug/pprof/", "", "Bearer "+token)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "goroutine") {
		t.Fatalf("GET /debug/pprof/ = %d, want 200 with pprof index", resp.StatusCode)
	}
	resp, _ = doAdminReq(t, http.MethodGet, base+"/debug/pprof/goroutine?debug=1", "", "Bearer "+token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /debug/pprof/goroutine = %d, want 200", resp.StatusCode)
	}

	// AdminToken must never leak into logs even if logged as an attr.
	srv.LogStore().Logger("server").Info("token check", "token", token, "msg_token", token)
	_, logsBody := doAdminReq(t, http.MethodGet, base+"/api/v1/logs", "", "Bearer "+token)
	if strings.Contains(logsBody, token) {
		t.Fatalf("logs leaked AdminToken: %s", logsBody)
	}
}

func TestServerAdminNonLoopbackBindWithTokenAllowsRemoteHost(t *testing.T) {
	t.Parallel()
	const token = "non-loopback-admin-token"

	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte("psk-non-loopback"),
		AdminAddr:  "0.0.0.0:0",
		AdminToken: token,
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if srv.adminLoopback {
		t.Fatal("srv.adminLoopback = true for 0.0.0.0:0, want false")
	}

	// Test the admin handler directly via httptest instead of binding 0.0.0.0:0 so
	// ephemeral Go test binaries do not trigger Windows Defender Firewall prompts.
	handler := srv.newAdminHTTPServer(srv.adminLoopback).Handler

	req := httptest.NewRequest(http.MethodGet, "http://vps.example.test:9090/api/v1/status", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated non-loopback request = %d, want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "http://vps.example.test:9090/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated non-loopback request = %d, want 200", rec.Code)
	}
}
