package server

import (
	"context"
	"crypto/tls"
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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

func doAdminReq(t *testing.T, hc *http.Client, method, url, hostOverride, bearer string) (*http.Response, string) {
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
	resp, err := hc.Do(req)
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

	statePath := filepath.Join(t.TempDir(), adminapi.ServerStateFile)
	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte(secretPSK),
		AdminAddr:  "127.0.0.1:0",
		StateFile:  statePath,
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
	hc := testutil.AdminTLSClient(t, statePath)
	base := "https://" + srv.AdminAddr().String()

	// Emit a debug log and a log that attempts to pass PSK to verify redaction.
	srv.LogStore().Logger("server").Debug("admin test debug marker", "psk", secretPSK, "client", "198.51.100.77")
	auth := "Bearer " + srv.adminToken

	// 1. Unauthenticated GET /api/v1/status & /api/v1/logs reject with 401 on loopback.
	for _, path := range []string{"/api/v1/status", "/api/v1/logs"} {
		resp, _ := doAdminReq(t, hc, http.MethodGet, base+path, "", "")
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s = %d, want 401", path, resp.StatusCode)
		}
	}

	// Authenticated GET /api/v1/status succeeds on loopback Host.
	resp, body := doAdminReq(t, hc, http.MethodGet, base+"/api/v1/status", "", auth)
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

	// 2. GET /api/v1/logs returns JSON array, supports level, limit & privacy=true, and redacts PSK.
	resp, body = doAdminReq(t, hc, http.MethodGet, base+"/api/v1/logs", "", auth)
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

	resp, body = doAdminReq(t, hc, http.MethodGet, base+"/api/v1/logs?privacy=true", "", auth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/logs?privacy=true = %d, want 200", resp.StatusCode)
	}
	if strings.Contains(body, "198.51.100.77") {
		t.Fatalf("GET /api/v1/logs?privacy=true failed to mask IP: %s", body)
	}
	resp, body = doAdminReq(t, hc, http.MethodGet, base+"/api/v1/status?privacy=true", "", auth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/status?privacy=true = %d, want 200", resp.StatusCode)
	}
	var privSnap ServerStatusSnapshot
	if err := json.Unmarshal([]byte(body), &privSnap); err != nil {
		t.Fatalf("decode privacy status: %v", err)
	}
	if strings.Contains(privSnap.ListenAddr, "127.0.0.1") {
		t.Fatalf("GET /api/v1/status?privacy=true did not mask ListenAddr: %q", privSnap.ListenAddr)
	}

	resp, body = doAdminReq(t, hc, http.MethodGet, base+"/api/v1/logs?level=info&limit=1", "", auth)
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

	resp, _ = doAdminReq(t, hc, http.MethodGet, base+"/api/v1/logs?limit=-1", "", auth)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("negative limit status = %d, want 400", resp.StatusCode)
	}
	resp, _ = doAdminReq(t, hc, http.MethodGet, base+"/api/v1/logs?level=bogus", "", auth)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid level status = %d, want 400", resp.StatusCode)
	}

	// 3. Read-only method enforcement: POST/PUT/DELETE rejected with 405.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		resp, _ = doAdminReq(t, hc, method, base+"/api/v1/status", "", auth)
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s /api/v1/status = %d, want 405", method, resp.StatusCode)
		}
		resp, _ = doAdminReq(t, hc, method, base+"/api/v1/logs", "", auth)
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s /api/v1/logs = %d, want 405", method, resp.StatusCode)
		}
	}

	// 4. Loopback Host validation rejects DNS-rebinding Host headers, accepts localhost/127.0.0.1/[::1].
	for _, goodHost := range []string{"localhost:9090", "localhost", "127.0.0.1:9090", "[::1]:9090"} {
		resp, _ = doAdminReq(t, hc, http.MethodGet, base+"/api/v1/status", goodHost, auth)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("goodHost %q = %d, want 200", goodHost, resp.StatusCode)
		}
	}
	for _, badHost := range []string{"evil.example:9090", "192.168.1.5:9090", "10.0.0.1"} {
		resp, _ = doAdminReq(t, hc, http.MethodGet, base+"/api/v1/status", badHost, auth)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("badHost %q = %d, want 403", badHost, resp.StatusCode)
		}
	}

	// 5. /debug/pprof/ requires Bearer token even when Pprof=false, and returns 404 when authenticated.
	for _, path := range []string{"/debug/pprof/", "/debug/pprof/goroutine", "/debug/pprof/cmdline"} {
		resp, _ = doAdminReq(t, hc, http.MethodGet, base+path, "", "")
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s with Pprof=false = %d, want 401", path, resp.StatusCode)
		}
		resp, _ = doAdminReq(t, hc, http.MethodGet, base+path, "", "Bearer "+srv.adminToken)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("authenticated GET %s with Pprof=false = %d, want 404", path, resp.StatusCode)
		}
	}
}

func TestServerAdminTokenAuthAndPprofEnabled(t *testing.T) {
	t.Parallel()
	const token = "adm-token-constant-time-9876"

	statePath := filepath.Join(t.TempDir(), adminapi.ServerStateFile)
	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte("psk-auth-pprof"),
		AdminAddr:  "127.0.0.1:0",
		StateFile:  statePath,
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

	hc := testutil.AdminTLSClient(t, statePath)
	base := "https://" + srv.AdminAddr().String()

	// Missing / wrong bearer token rejected with 401 across status, logs, and pprof.
	for _, path := range []string{"/api/v1/status", "/api/v1/logs", "/debug/pprof/"} {
		for _, auth := range []string{"", "Basic dXNlcjpwYXNz", "Bearer wrong-token", "Bearer " + token[:len(token)-1]} {
			resp, _ := doAdminReq(t, hc, http.MethodGet, base+path, "", auth)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("GET %s with auth=%q = %d, want 401", path, auth, resp.StatusCode)
			}
		}
	}

	// Valid Bearer token succeeds for status, logs, and /debug/pprof/.
	resp, _ := doAdminReq(t, hc, http.MethodGet, base+"/api/v1/status", "", "Bearer "+token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/status with valid token = %d, want 200", resp.StatusCode)
	}
	resp, body := doAdminReq(t, hc, http.MethodGet, base+"/debug/pprof/", "", "Bearer "+token)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "goroutine") {
		t.Fatalf("GET /debug/pprof/ = %d, want 200 with pprof index", resp.StatusCode)
	}
	resp, _ = doAdminReq(t, hc, http.MethodGet, base+"/debug/pprof/goroutine?debug=1", "", "Bearer "+token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /debug/pprof/goroutine = %d, want 200", resp.StatusCode)
	}
	for _, cmdlinePath := range []string{"/debug/pprof/cmdline", "/debug/pprof/cmdline/", "/debug/pprof//cmdline"} {
		resp, _ = doAdminReq(t, hc, http.MethodGet, base+cmdlinePath, "", "Bearer "+token)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s with valid token = %d, want 404", cmdlinePath, resp.StatusCode)
		}
	}

	// AdminToken must never leak into logs even if logged as an attr.
	srv.LogStore().Logger("server").Info("token check", "token", token, "msg_token", token)
	_, logsBody := doAdminReq(t, hc, http.MethodGet, base+"/api/v1/logs", "", "Bearer "+token)
	if strings.Contains(logsBody, token) {
		t.Fatalf("logs leaked AdminToken: %s", logsBody)
	}
}

func TestServerAdminPprofAlwaysRequiresBootTokenAndBlocksCmdline(t *testing.T) {
	t.Parallel()
	statePath := filepath.Join(t.TempDir(), "state", adminapi.ServerStateFile)

	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte("psk-boot-token-pprof"),
		AdminAddr:  "127.0.0.1:0",
		StateFile:  statePath,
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

	st, err := adminapi.ReadRuntimeState(statePath)
	if err != nil {
		t.Fatalf("ReadRuntimeState: %v", err)
	}
	if st.Token == "" {
		t.Fatal("expected non-empty per-boot token in runtime state")
	}
	if st.AdminScheme != "https" || st.CertPin != srv.CertPin() {
		t.Fatalf("loopback RuntimeState scheme/pin = (%q, %q), want HTTPS and the server certificate pin", st.AdminScheme, st.CertPin)
	}

	hc := testutil.AdminTLSClient(t, statePath)
	base := "https://" + srv.AdminAddr().String()

	// Loopback status/logs/pprof MUST require the per-boot Bearer token even when -admin-token is unset.
	for _, p := range []string{"/api/v1/status", "/api/v1/logs", "/debug/pprof/", "/debug/pprof/goroutine", "/debug/pprof/cmdline"} {
		resp, _ := doAdminReq(t, hc, http.MethodGet, base+p, "", "")
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s = %d, want 401", p, resp.StatusCode)
		}
	}
	if resp, _ := doAdminReq(t, hc, http.MethodGet, base+"/api/v1/status", "", "Bearer "+st.Token); resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated GET /api/v1/status = %d, want 200", resp.StatusCode)
	}

	// With the per-boot Bearer token, pprof index/goroutine succeed, but cmdline returns 404.
	resp, body := doAdminReq(t, hc, http.MethodGet, base+"/debug/pprof/", "", "Bearer "+st.Token)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "goroutine") {
		t.Fatalf("GET /debug/pprof/ with boot token = %d, want 200", resp.StatusCode)
	}
	resp, _ = doAdminReq(t, hc, http.MethodGet, base+"/debug/pprof/cmdline", "", "Bearer "+st.Token)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /debug/pprof/cmdline with boot token = %d, want 404", resp.StatusCode)
	}
}

func TestServerAdminNonLoopbackBindEnforcesTLSAndToken(t *testing.T) {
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

	// Test the admin handler directly via httptest and Host.StartWithListener on a loopback
	// socket so ephemeral Go test binaries do not trigger Windows Defender Firewall prompts.
	host, err := srv.newAdminHost(srv.adminLoopback, time.Now().UTC())
	if err != nil {
		t.Fatalf("newAdminHost: %v", err)
	}
	handler := host.Handler()

	req := httptest.NewRequest(http.MethodGet, "https://vps.example.test:9090/api/v1/status", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated non-loopback request = %d, want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "https://vps.example.test:9090/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated non-loopback request = %d, want 200", rec.Code)
	}

	// Verify Host.StartWithListener enforces TLS on non-loopback admin listeners.
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	if err := host.StartWithListener(rawLn); err != nil {
		_ = rawLn.Close()
		t.Fatalf("StartWithListener: %v", err)
	}
	defer func() {
		_ = host.Close()
	}()

	// Plaintext HTTP against the non-loopback TLS listener must fail.
	plainReq, _ := http.NewRequest(http.MethodGet, "http://"+rawLn.Addr().String()+"/api/v1/status", nil)
	plainReq.Header.Set("Authorization", "Bearer "+token)
	if plainResp, err := (&http.Client{Timeout: time.Second}).Do(plainReq); err == nil {
		_ = plainResp.Body.Close()
		if plainResp.StatusCode == http.StatusOK {
			t.Fatal("plaintext HTTP succeeded against non-loopback admin listener, want TLS enforced")
		}
	}

	// HTTPS with Bearer token succeeds and presents the server's pinned certificate.
	var presentedPin string
	httpsClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		},
	}
	httpsReq, _ := http.NewRequest(http.MethodGet, "https://"+rawLn.Addr().String()+"/api/v1/status", nil)
	httpsReq.Header.Set("Authorization", "Bearer "+token)
	httpsResp, err := httpsClient.Do(httpsReq)
	if err != nil {
		t.Fatalf("HTTPS request to non-loopback admin listener failed: %v", err)
	}
	defer httpsResp.Body.Close()
	if httpsResp.TLS == nil || len(httpsResp.TLS.PeerCertificates) == 0 {
		t.Fatal("expected TLS peer certificates on non-loopback admin response")
	}
	presentedPin = proto.CertPinFromDER(httpsResp.TLS.PeerCertificates[0].Raw).String()
	if presentedPin != srv.CertPin() {
		t.Fatalf("non-loopback admin cert pin = %q, want %q", presentedPin, srv.CertPin())
	}
	if httpsResp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS GET /api/v1/status = %d, want 200", httpsResp.StatusCode)
	}

	// Verify adminapi.Client connects over pinned HTTPS when AdminScheme="https" and CertPin=srv.CertPin().
	pinnedClient, err := adminapi.NewClient(adminapi.ClientConfig{
		AdminAddr:   rawLn.Addr().String(),
		AdminScheme: "https",
		CertPin:     srv.CertPin(),
		Token:       token,
	})
	if err != nil {
		t.Fatalf("adminapi.NewClient(pinned https): %v", err)
	}
	defer pinnedClient.Close()
	var snap ServerStatusSnapshot
	if err := pinnedClient.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &snap); err != nil {
		t.Fatalf("pinnedClient.DoJSON(/api/v1/status): %v", err)
	}
	if snap.CertPin != srv.CertPin() {
		t.Fatalf("snap.CertPin = %q, want %q", snap.CertPin, srv.CertPin())
	}
}

func TestServerEnforcesMaxActiveSessions(t *testing.T) {
	t.Parallel()
	const psk = "max-active-sessions-psk"

	srv, err := New(Config{
		ListenAddr:        "127.0.0.1:0",
		PSK:               []byte(psk),
		MaxActiveSessions: 2,
		Logger:            log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	pin, err := proto.ParseCertPin(srv.CertPin())
	if err != nil {
		t.Fatal(err)
	}

	dialAuth := func() (net.Conn, proto.SessionGrant, error) {
		raw, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
		if err != nil {
			return nil, proto.SessionGrant{}, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		c, g, err := proto.ClientControlHandshake(ctx, raw, proto.ControlClientOptions{
			PSK:      []byte(psk),
			CertPins: []proto.CertPin{pin},
		})
		if err != nil {
			_ = raw.Close()
			return nil, proto.SessionGrant{}, err
		}
		return c, g, nil
	}

	c1, _, err := dialAuth()
	if err != nil {
		t.Fatalf("session 1 failed: %v", err)
	}
	defer c1.Close()

	c2, _, err := dialAuth()
	if err != nil {
		t.Fatalf("session 2 failed: %v", err)
	}
	defer c2.Close()

	// Wait briefly for server goroutines to enter sessionSem.
	deadline := time.Now().Add(time.Second)
	for srv.Status().ActiveSessions < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	// 3rd authenticated connection passes gate.accept (which occurs before sessionSem) or
	// is rejected when trying to acquire the active session cap, so opening a stream/reading EOF fails.
	raw3, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial 3: %v", err)
	}
	ctx3, cancel3 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel3()
	if c3, _, err := proto.ClientControlHandshake(ctx3, raw3, proto.ControlClientOptions{
		PSK:      []byte(psk),
		CertPins: []proto.CertPin{pin},
	}); err == nil {
		_ = c3.Close()
		t.Fatal("expected 3rd session beyond MaxActiveSessions=2 to be rejected before SessionGrant")
	}
	_ = raw3.Close()

	// Closing session 1 frees a slot so a new session succeeds.
	_ = c1.Close()
	deadline = time.Now().Add(2 * time.Second)
	for srv.Status().ActiveSessions >= 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	c4, _, err := dialAuth()
	if err != nil {
		t.Fatalf("session after slot freed failed: %v", err)
	}
	_ = c4.Close()
}

func TestServerAdminLogsSinceSeqAndValidation(t *testing.T) {
	t.Parallel()
	const secretPSK = "since-seq-secret-psk-99"

	statePath := filepath.Join(t.TempDir(), adminapi.ServerStateFile)
	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte(secretPSK),
		AdminAddr:  "127.0.0.1:0",
		StateFile:  statePath,
		LogLevel:   "info",
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	logger := srv.LogStore().Logger("server")
	logger.Info("marker-1")
	logger.Info("marker-2", "psk", secretPSK)
	logger.Info("marker-3")

	hc := testutil.AdminTLSClient(t, statePath)
	base := "https://" + srv.AdminAddr().String()
	auth := "Bearer " + srv.adminToken
	resp, body := doAdminReq(t, hc, http.MethodGet, base+"/api/v1/logs", "", auth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/logs = %d", resp.StatusCode)
	}
	var initial []obs.LogEntry
	if err := json.Unmarshal([]byte(body), &initial); err != nil {
		t.Fatalf("decode initial logs: %v", err)
	}
	var marker1Seq uint64
	for _, e := range initial {
		if e.Message == "marker-1" {
			marker1Seq = e.Seq
			break
		}
	}
	if marker1Seq == 0 {
		t.Fatalf("marker-1 not found in %+v", initial)
	}

	// since_seq=marker1Seq&limit=1 returns only marker-2, with secret redacted.
	resp, body = doAdminReq(t, hc, http.MethodGet, base+"/api/v1/logs?since_seq="+jsonNumber(marker1Seq)+"&limit=1", "", auth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET since_seq&limit=1 = %d", resp.StatusCode)
	}
	if strings.Contains(body, secretPSK) {
		t.Fatalf("since_seq response leaked PSK: %s", body)
	}
	var page1 []obs.LogEntry
	if err := json.Unmarshal([]byte(body), &page1); err != nil {
		t.Fatalf("decode page1: %v", err)
	}
	if len(page1) != 1 || page1[0].Message != "marker-2" || page1[0].Seq <= marker1Seq {
		t.Fatalf("page1 = %+v, want [marker-2] with seq > %d", page1, marker1Seq)
	}

	// Next cursor returns marker-3.
	resp, body = doAdminReq(t, hc, http.MethodGet, base+"/api/v1/logs?since_seq="+jsonNumber(page1[0].Seq), "", auth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET next page = %d", resp.StatusCode)
	}
	var page2 []obs.LogEntry
	if err := json.Unmarshal([]byte(body), &page2); err != nil {
		t.Fatalf("decode page2: %v", err)
	}
	if len(page2) != 1 || page2[0].Message != "marker-3" {
		t.Fatalf("page2 = %+v, want [marker-3]", page2)
	}

	// Invalid since_seq rejected with 400.
	for _, bad := range []string{"-1", "abc", "1.5"} {
		resp, _ = doAdminReq(t, hc, http.MethodGet, base+"/api/v1/logs?since_seq="+bad, "", auth)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("since_seq=%q status = %d, want 400", bad, resp.StatusCode)
		}
	}
}

func jsonNumber(v uint64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestServerRuntimeStateFileBootTokenAndSingleInstance(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), "run", adminapi.ServerStateFile)
	srv1, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte("psk-state-file-test"),
		AdminAddr:  "127.0.0.1:0",
		StateFile:  statePath,
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New(srv1): %v", err)
	}
	if err := srv1.Start(); err != nil {
		t.Fatalf("Start(srv1): %v", err)
	}
	closed1 := false
	defer func() {
		if !closed1 {
			_ = srv1.Close()
		}
	}()

	if runtime.GOOS != "windows" {
		info, err := os.Stat(statePath)
		if err != nil {
			t.Fatalf("Stat statePath: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("statePath mode = %#o, want 0600", info.Mode().Perm())
		}
	}

	st, err := adminapi.ReadRuntimeState(statePath)
	if err != nil {
		t.Fatalf("ReadRuntimeState: %v", err)
	}
	if st.PID != os.Getpid() || st.AdminAddr != srv1.AdminAddr().String() || len(st.Token) != 64 {
		t.Fatalf("unexpected RuntimeState: %+v", st)
	}

	// Boot token must be registered on LogStore().Redactor() so it never leaks in logs.
	srv1.LogStore().Logger("server").Info("boot token leak probe", "token", st.Token, "raw", st.Token)
	hc := testutil.AdminTLSClient(t, statePath)
	base := "https://" + st.AdminAddr
	resp, logsBody := doAdminReq(t, hc, http.MethodGet, base+"/api/v1/logs", "", "Bearer "+st.Token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/logs = %d, want 200", resp.StatusCode)
	}
	if strings.Contains(logsBody, st.Token) {
		t.Fatalf("logs leaked per-boot token: %s", logsBody)
	}

	// Non-legacy routes require the per-boot Bearer token even when -admin-token was unset.
	resp, _ = doAdminReq(t, hc, http.MethodPost, base+"/api/v1/link", "", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST /api/v1/link = %d, want 401", resp.StatusCode)
	}
	// With token + wrong Content-Type, middleware rejects with 415.
	req, _ := http.NewRequest(http.MethodPost, base+"/api/v1/link", strings.NewReader("x=1"))
	req.Header.Set("Authorization", "Bearer "+st.Token)
	req.Header.Set("Content-Type", "text/plain")
	respCT, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = respCT.Body.Close()
	if respCT.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("POST with text/plain = %d, want 415", respCT.StatusCode)
	}

	// Simulate another live PID holding a separate state file and verify srvConflict.Start() fails fast.
	conflictPath := filepath.Join(t.TempDir(), "conflict", adminapi.ServerStateFile)
	liveCmd := exec.Command(os.Args[0], "-test.run=^TestServerAdminHelperProcess$")
	liveCmd.Env = append(os.Environ(), "RDP_BROKER_SERVER_TEST_HELPER=1")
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

	conflictLease, err := adminapi.AcquireRuntimeState(conflictPath, adminapi.RuntimeState{
		PID:       liveCmd.Process.Pid,
		AdminAddr: "127.0.0.1:19998",
		Token:     "live-other-token",
	})
	if err != nil {
		t.Fatalf("seed live state: %v", err)
	}
	defer func() { _ = conflictLease.Release() }()
	srvConflict, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte("psk-state-file-test"),
		AdminAddr:  "127.0.0.1:0",
		StateFile:  conflictPath,
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New(srvConflict): %v", err)
	}
	if err := srvConflict.Start(); !errors.Is(err, adminapi.ErrAlreadyRunning) {
		_ = srvConflict.Close()
		t.Fatalf("Start(srvConflict) = %v, want ErrAlreadyRunning", err)
	}
	_ = srvConflict.Close()
	// Live owner's state file must remain intact.
	if stConflict, err := adminapi.ReadRuntimeState(conflictPath); err != nil || stConflict.PID != liveCmd.Process.Pid {
		t.Fatalf("live conflict state file corrupted/removed: %+v err=%v", stConflict, err)
	}
	_ = conflictLease.Release()
	stopChild()

	if err := srv1.Close(); err != nil {
		t.Fatalf("srv1.Close: %v", err)
	}
	closed1 = true
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("statePath still exists after Close(): err=%v", err)
	}

	// Stale state file with dead PID (without lock held) is replaced on Start().
	staleRaw, err := json.Marshal(adminapi.RuntimeState{
		PID:       liveCmd.Process.Pid,
		AdminAddr: "127.0.0.1:19999",
		Token:     "stale-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, staleRaw, 0o600); err != nil {
		t.Fatalf("seed stale state: %v", err)
	}

	srv2, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte("psk-state-file-test"),
		AdminAddr:  "127.0.0.1:0",
		StateFile:  statePath,
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New(srv2): %v", err)
	}
	if err := srv2.Start(); err != nil {
		t.Fatalf("Start(srv2) with stale state file: %v", err)
	}
	defer srv2.Close()
	st2, err := adminapi.ReadRuntimeState(statePath)
	if err != nil {
		t.Fatalf("ReadRuntimeState(srv2): %v", err)
	}
	if st2.PID != os.Getpid() || st2.Token == "stale-token" {
		t.Fatalf("expected replaced state for srv2, got %+v", st2)
	}
}

func TestServerAdminHelperProcess(t *testing.T) {
	if os.Getenv("RDP_BROKER_SERVER_TEST_HELPER") != "1" {
		return
	}
	buf := make([]byte, 1)
	_, _ = os.Stdin.Read(buf)
	os.Exit(0)
}

func TestServerAdminStatusReportsVersion(t *testing.T) {
	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte("psk-status-version"),
		AdminAddr:  "127.0.0.1:0",
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Close()
	host, err := srv.newAdminHost(true, time.Now().UTC())
	if err != nil {
		t.Fatalf("newAdminHost: %v", err)
	}
	handler := host.Handler()

	checkStatusVersion := func(want string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/api/v1/status", nil)
		req.Header.Set("Authorization", "Bearer "+srv.adminToken)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/status = %d, want 200", rec.Code)
		}
		var snap ServerStatusSnapshot
		if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
			t.Fatalf("unmarshal status: %v", err)
		}
		if snap.Version != want {
			t.Fatalf("status Version = %q, want %q", snap.Version, want)
		}
	}

	checkStatusVersion("dev")

	origVersion := version.Version
	t.Cleanup(func() { version.Version = origVersion })
	version.Version = "v1.9.0"
	checkStatusVersion("v1.9.0")
}

func doAdminPostJSON(t *testing.T, hc *http.Client, url, hostOverride, bearer, contentType, rawBody string) (*http.Response, string) {
	t.Helper()
	var bodyReader io.Reader
	if rawBody != "" {
		bodyReader = strings.NewReader(rawBody)
	}
	req, err := http.NewRequest(http.MethodPost, url, bodyReader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if hostOverride != "" {
		req.Host = hostOverride
	}
	if bearer != "" {
		req.Header.Set("Authorization", bearer)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("Do(POST %s): %v", url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return resp, string(b)
}

func TestServerAdminLogLevelAndLinkEndpoints(t *testing.T) {
	t.Parallel()
	const secretPSK = "admin-post-secret-psk-77"
	statePath := filepath.Join(t.TempDir(), "state", adminapi.ServerStateFile)

	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PublicHost: "vpn.example.test",
		PSK:        []byte(secretPSK),
		AdminAddr:  "127.0.0.1:0",
		StateFile:  statePath,
		LogLevel:   "info",
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	st, err := adminapi.ReadRuntimeState(statePath)
	if err != nil {
		t.Fatalf("ReadRuntimeState: %v", err)
	}
	hc := testutil.AdminTLSClient(t, statePath)
	base := "https://" + st.AdminAddr
	auth := "Bearer " + st.Token

	// All administrative writes require a bearer token and the checked host.
	for _, path := range []string{"/api/v1/log-level", "/api/v1/link", "/api/v1/traffic"} {
		resp, _ := doAdminPostJSON(t, hc, base+path, "", "", "application/json", "{}")
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated POST %s = %d, want 401", path, resp.StatusCode)
		}
		resp, _ = doAdminPostJSON(t, hc, base+path, "", "Bearer wrong-token", "application/json", "{}")
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("bad-token POST %s = %d, want 401", path, resp.StatusCode)
		}
		resp, _ = doAdminPostJSON(t, hc, base+path, "evil.example:9090", auth, "application/json", "{}")
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("non-loopback Host POST %s = %d, want 403", path, resp.StatusCode)
		}
		resp, _ = doAdminPostJSON(t, hc, base+path, "", auth, "text/plain", "{}")
		if resp.StatusCode != http.StatusUnsupportedMediaType {
			t.Fatalf("bad Content-Type POST %s = %d, want 415", path, resp.StatusCode)
		}
		resp, _ = doAdminReq(t, hc, http.MethodGet, base+path, "", auth)
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("GET %s = %d, want 405", path, resp.StatusCode)
		}
	}

	for _, payload := range []string{`{}`, `{"reset_day":-1}`, `{"reset_day":32}`, `{"reset_day":null}`, `{"reset_day":"1"}`, `{"reset_day":1}{}`} {
		resp, _ := doAdminPostJSON(t, hc, base+"/api/v1/traffic", "", auth, "application/json", payload)
		if resp.StatusCode != http.StatusBadRequest || srv.Status().Traffic.ResetDay != 1 {
			t.Fatalf("invalid traffic day accepted, status %d", resp.StatusCode)
		}
	}
	for _, day := range []int{31, 0, 1} {
		payload := `{"reset_day":` + strconv.Itoa(day) + `}`
		resp, _ := doAdminPostJSON(t, hc, base+"/api/v1/traffic", "", auth, "application/json", payload)
		if resp.StatusCode != http.StatusOK || srv.Status().Traffic.ResetDay != day {
			t.Fatalf("set traffic day %d failed, status %d", day, resp.StatusCode)
		}
	}

	// 2. POST /api/v1/log-level switches level and updates Status().LogLevel.
	resp, body := doAdminPostJSON(t, hc, base+"/api/v1/log-level", "", auth, "application/json", `{"level":"debug"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/log-level debug = %d, body=%s", resp.StatusCode, body)
	}
	var lvlResp struct {
		OK       bool   `json:"ok"`
		Level    string `json:"level"`
		LogLevel string `json:"log_level"`
	}
	if err := json.Unmarshal([]byte(body), &lvlResp); err != nil || !lvlResp.OK || lvlResp.Level != "debug" || lvlResp.LogLevel != "debug" {
		t.Fatalf("unexpected log-level response: %q err=%v", body, err)
	}
	if got := srv.Status().LogLevel; got != "debug" {
		t.Fatalf("Status().LogLevel = %q, want debug", got)
	}

	resp, body = doAdminPostJSON(t, hc, base+"/api/v1/log-level", "", auth, "application/json", `{"level":"info"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/log-level info = %d, body=%s", resp.StatusCode, body)
	}
	lvlResp = struct {
		OK       bool   `json:"ok"`
		Level    string `json:"level"`
		LogLevel string `json:"log_level"`
	}{}
	if err := json.Unmarshal([]byte(body), &lvlResp); err != nil || !lvlResp.OK || lvlResp.Level != "info" || lvlResp.LogLevel != "info" {
		t.Fatalf("unexpected log-level info response: %q err=%v", body, err)
	}
	for _, bad := range []string{`{"level":"warn"}`, `{"level":""}`, `{bad-json`} {
		resp, _ = doAdminPostJSON(t, hc, base+"/api/v1/log-level", "", auth, "application/json", bad)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST /api/v1/log-level %s = %d, want 400", bad, resp.StatusCode)
		}
	}

	// 3. POST /api/v1/link returns valid rdpbroker:// link and never leaks it via GET status/logs.
	resp, body = doAdminPostJSON(t, hc, base+"/api/v1/link", "", auth, "application/json", `{}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/link {} = %d, body=%s", resp.StatusCode, body)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("POST /api/v1/link Cache-Control = %q, want no-store", cc)
	}
	var linkResp struct {
		Link       string `json:"link"`
		PublicHost string `json:"public_host"`
	}
	if err := json.Unmarshal([]byte(body), &linkResp); err != nil {
		t.Fatalf("decode /api/v1/link: %v", err)
	}
	if linkResp.PublicHost != "vpn.example.test" {
		t.Fatalf("PublicHost = %q, want vpn.example.test", linkResp.PublicHost)
	}
	parsed, err := proto.ParseConnectionLink(linkResp.Link)
	if err != nil {
		t.Fatalf("ParseConnectionLink(%q): %v", linkResp.Link, err)
	}
	_, listenPort, _ := net.SplitHostPort(srv.Addr().String())
	if parsed.ServerAddr != "vpn.example.test:"+listenPort || string(parsed.PSK) != secretPSK {
		t.Fatalf("unexpected parsed link: %+v", parsed)
	}

	// Host override works via POST /api/v1/link.
	resp, body = doAdminPostJSON(t, hc, base+"/api/v1/link", "", auth, "application/json", `{"host":"override.example.org:9443"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/link override = %d, body=%s", resp.StatusCode, body)
	}
	if err := json.Unmarshal([]byte(body), &linkResp); err != nil {
		t.Fatal(err)
	}
	parsedOv, err := proto.ParseConnectionLink(linkResp.Link)
	if err != nil || parsedOv.ServerAddr != "override.example.org:9443" {
		t.Fatalf("override parsed link = %+v, err=%v", parsedOv, err)
	}

	// GET /api/v1/status & /api/v1/logs must require auth and never expose PSK or generated links.
	_, statusBody := doAdminReq(t, hc, http.MethodGet, base+"/api/v1/status", "", auth)
	if strings.Contains(statusBody, secretPSK) || strings.Contains(statusBody, "rdpbroker://") {
		t.Fatalf("GET /api/v1/status leaked secret/link: %s", statusBody)
	}
	var snap ServerStatusSnapshot
	if err := json.Unmarshal([]byte(statusBody), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.LogLevel != "info" || snap.PublicHost != "vpn.example.test" || !snap.LinkAvailable {
		t.Fatalf("unexpected status snapshot: %+v", snap)
	}
	srv.LogStore().Logger("server").Info("link leak check", "link", linkResp.Link)
	_, logsBody := doAdminReq(t, hc, http.MethodGet, base+"/api/v1/logs", "", auth)
	if strings.Contains(logsBody, secretPSK) || strings.Contains(logsBody, "rdpbroker://") {
		t.Fatalf("GET /api/v1/logs leaked secret/link: %s", logsBody)
	}

	// 4. Non-wildcard -listen 127.0.0.1:0 resolves public_host to 127.0.0.1 when -public-host is unset.
	const loopToken = "loopback-link-token"
	loopStatePath := filepath.Join(t.TempDir(), adminapi.ServerStateFile)
	srvLoop, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte(secretPSK),
		AdminAddr:  "127.0.0.1:0",
		StateFile:  loopStatePath,
		AdminToken: loopToken,
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New(loopback): %v", err)
	}
	if err := srvLoop.Start(); err != nil {
		t.Fatalf("Start(loopback): %v", err)
	}
	defer srvLoop.Close()

	resp, body = doAdminPostJSON(t, testutil.AdminTLSClient(t, loopStatePath), "https://"+srvLoop.AdminAddr().String()+"/api/v1/link", "", "Bearer "+loopToken, "application/json", `{}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("loopback POST /api/v1/link = %d, body=%s", resp.StatusCode, body)
	}
	var loopLinkResp struct {
		Link       string `json:"link"`
		PublicHost string `json:"public_host"`
	}
	if err := json.Unmarshal([]byte(body), &loopLinkResp); err != nil {
		t.Fatalf("decode loopback /api/v1/link: %v", err)
	}
	if loopLinkResp.PublicHost != "127.0.0.1" {
		t.Fatalf("loopback PublicHost = %q, want 127.0.0.1", loopLinkResp.PublicHost)
	}
	parsedLoop, err := proto.ParseConnectionLink(loopLinkResp.Link)
	if err != nil {
		t.Fatalf("ParseConnectionLink(loopback): %v", err)
	}
	_, loopPort, _ := net.SplitHostPort(srvLoop.Addr().String())
	if parsedLoop.ServerAddr != "127.0.0.1:"+loopPort {
		t.Fatalf("loopback ServerAddr = %q, want 127.0.0.1:%s", parsedLoop.ServerAddr, loopPort)
	}

	// 5. Unresolved public host returns 422 unless {"host":...} is supplied.
	if resolveLocalNonPrivateIP(net.InterfaceAddrs) == "" {
		const unresToken = "unres-link-token"
		srvUnres, err := New(Config{
			ListenAddr: ":0",
			PSK:        []byte(secretPSK),
			AdminAddr:  "127.0.0.1:0",
			AdminToken: unresToken,
			Logger:     log.New(io.Discard, "", 0),
		})
		if err != nil {
			t.Fatalf("New(unresolved): %v", err)
		}
		defer srvUnres.Close()
		unresHost, err := srvUnres.newAdminHost(true, time.Now().UTC())
		if err != nil {
			t.Fatalf("newAdminHost(unresolved): %v", err)
		}
		handler := unresHost.Handler()
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/link", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+unresToken)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("unresolved POST /api/v1/link = %d, want 422; body=%s", rec.Code, rec.Body.String())
		}

		req2 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/link", strings.NewReader(`{"host":"203.0.113.55:3389"}`))
		req2.Header.Set("Authorization", "Bearer "+unresToken)
		req2.Header.Set("Content-Type", "application/json")
		rec2 := httptest.NewRecorder()
		handler.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusOK {
			t.Fatalf("override POST /api/v1/link on unresolved server = %d, want 200; body=%s", rec2.Code, rec2.Body.String())
		}
	}
}

func TestConfigRejectsWhitespaceAdminToken(t *testing.T) {
	cfg := Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte("whitespace-token-psk"),
		AdminAddr:  "127.0.0.1:0",
		AdminToken: "   \t\n ",
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("Config.Validate() succeeded with whitespace-only AdminToken, want error")
	}
	if _, err := New(cfg); err == nil {
		t.Fatal("New() succeeded with whitespace-only AdminToken, want error")
	}
}

func TestServerWhitespaceAdminAddrStartsWithoutAdminHost(t *testing.T) {
	t.Parallel()

	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte("ws-admin-addr-psk"),
		AdminAddr:  "   \t  ",
	})
	if err != nil {
		t.Fatalf("New(whitespace AdminAddr): %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start(whitespace AdminAddr): %v", err)
	}
	defer func() { _ = srv.Close() }()
	if srv.AdminAddr() != nil {
		t.Fatalf("AdminAddr() = %v, want nil", srv.AdminAddr())
	}
}
