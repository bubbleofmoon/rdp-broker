package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

func doClientAdminReq(t *testing.T, hc *http.Client, method, url, hostOverride, bearer, contentType, body string) (*http.Response, string) {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		t.Fatalf("NewRequest(%s %s): %v", method, url, err)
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
		t.Fatalf("Do(%s %s): %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return resp, string(raw)
}

func TestClientAdminConfigValidation(t *testing.T) {
	t.Parallel()

	for _, bad := range []Config{
		{
			ServerAddr: "127.0.0.1:1",
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        []byte("cfg-psk"),
			Insecure:   true,
			AdminAddr:  "0.0.0.0:9090",
		},
		{
			ServerAddr: "127.0.0.1:1",
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        []byte("cfg-psk"),
			Insecure:   true,
			AdminAddr:  "0.0.0.0:9090",
			AdminToken: "explicit-token",
		},
		{
			ServerAddr: "127.0.0.1:1",
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        []byte("cfg-psk"),
			Insecure:   true,
			AdminAddr:  ":9090",
			AdminToken: "explicit-token",
		},
	} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("expected error for non-loopback AdminAddr %q", bad.AdminAddr)
		}
	}

	for _, goodAddr := range []string{"127.0.0.1:0", "[::1]:9090", "localhost:9090"} {
		if err := (Config{
			ServerAddr: "127.0.0.1:1",
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        []byte("cfg-psk"),
			Insecure:   true,
			AdminAddr:  goodAddr,
		}).Validate(); err != nil {
			t.Fatalf("unexpected validation error for %q: %v", goodAddr, err)
		}
	}
}

func TestClientAdminCoreEndpointsAuthStateFileAndShutdown(t *testing.T) {
	const secretPSK = "client-admin-secret-psk-42"

	origVersion := version.Version
	t.Cleanup(func() { version.Version = origVersion })
	version.Version = "v1.8.0-test"

	statePath := filepath.Join(t.TempDir(), "state", adminapi.ClientStateFile)
	cl := New(Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte(secretPSK),
		Insecure:   true,
		AdminAddr:  "127.0.0.1:0",
		StateFile:  statePath,
		LogLevel:   "info",
		Logger:     log.New(io.Discard, "", 0),
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = cl.Close()
		}
	}()

	if cl.AdminAddr() == nil {
		t.Fatal("AdminAddr() = nil")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(statePath)
		if err != nil {
			t.Fatalf("Stat statePath: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("statePath mode = %#o, want 0600", info.Mode().Perm())
		}
	}

	rawState, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("ReadFile statePath: %v", err)
	}
	if strings.Contains(string(rawState), secretPSK) {
		t.Fatalf("runtime state file leaked PSK:\n%s", string(rawState))
	}
	st, err := adminapi.ReadRuntimeState(statePath)
	if err != nil {
		t.Fatalf("ReadRuntimeState: %v", err)
	}
	if st.PID != os.Getpid() || st.AdminAddr != cl.AdminAddr().String() || st.SOCKSAddr != cl.Addr().String() || len(st.Token) != 64 {
		t.Fatalf("unexpected RuntimeState: %+v", st)
	}

	hc := testutil.AdminTLSClient(t, statePath)
	base := "https://" + st.AdminAddr
	auth := "Bearer " + st.Token

	// 1. Every endpoint rejects missing/wrong Bearer token (401) and non-loopback Host (403).
	for _, ep := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/status"},
		{http.MethodGet, "/api/v1/logs"},
		{http.MethodPost, "/api/v1/reconnect"},
		{http.MethodPost, "/api/v1/log-level"},
		{http.MethodPost, "/api/v1/preflight"},
		{http.MethodPost, "/api/v1/speedtest"},
		{http.MethodPost, "/api/v1/diag-export"},
		{http.MethodPost, "/api/v1/shutdown"},
	} {
		resp, _ := doClientAdminReq(t, hc, ep.method, base+ep.path, "", "", "application/json", "")
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s %s without token = %d, want 401", ep.method, ep.path, resp.StatusCode)
		}
		resp, _ = doClientAdminReq(t, hc, ep.method, base+ep.path, "", "Bearer wrong-token", "application/json", "")
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s %s with wrong token = %d, want 401", ep.method, ep.path, resp.StatusCode)
		}
		resp, _ = doClientAdminReq(t, hc, ep.method, base+ep.path, "evil.example:8080", auth, "application/json", "")
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s with evil Host = %d, want 403", ep.method, ep.path, resp.StatusCode)
		}
	}

	// 2. Method enforcement and Content-Type enforcement.
	resp, _ := doClientAdminReq(t, hc, http.MethodPost, base+"/api/v1/status", "", auth, "application/json", "")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/v1/status = %d, want 405", resp.StatusCode)
	}
	resp, _ = doClientAdminReq(t, hc, http.MethodGet, base+"/api/v1/reconnect", "", auth, "", "")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/v1/reconnect = %d, want 405", resp.StatusCode)
	}
	resp, _ = doClientAdminReq(t, hc, http.MethodPost, base+"/api/v1/log-level", "", auth, "text/plain", `{"level":"debug"}`)
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("POST with text/plain = %d, want 415", resp.StatusCode)
	}

	// 3. GET /api/v1/status returns ClientStatusSnapshot with version, log_level, socks_addr, and zero secrets.
	resp, body := doClientAdminReq(t, hc, http.MethodGet, base+"/api/v1/status", "", auth, "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/status = %d, want 200; body=%s", resp.StatusCode, body)
	}
	if strings.Contains(body, secretPSK) || strings.Contains(body, st.Token) {
		t.Fatalf("status leaked secret: %s", body)
	}
	var snap ClientStatusSnapshot
	if err := json.Unmarshal([]byte(body), &snap); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if snap.Version != "v1.8.0-test" || snap.LogLevel != "info" || snap.SOCKSAddr != cl.Addr().String() {
		t.Fatalf("unexpected status snapshot: %+v", snap)
	}

	// 4. POST /api/v1/log-level switches info <-> debug and rejects invalid levels.
	resp, _ = doClientAdminReq(t, hc, http.MethodPost, base+"/api/v1/log-level", "", auth, "application/json", `{"level":"trace"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST invalid log-level = %d, want 400", resp.StatusCode)
	}
	resp, body = doClientAdminReq(t, hc, http.MethodPost, base+"/api/v1/log-level", "", auth, "application/json", `{"level":"debug"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST log-level debug = %d, want 200; body=%s", resp.StatusCode, body)
	}
	var lvlResp struct {
		OK       bool   `json:"ok"`
		Level    string `json:"level"`
		LogLevel string `json:"log_level"`
	}
	if err := json.Unmarshal([]byte(body), &lvlResp); err != nil || !lvlResp.OK || lvlResp.Level != "debug" || lvlResp.LogLevel != "debug" {
		t.Fatalf("unexpected POST /api/v1/log-level response: %q err=%v", body, err)
	}
	resp, body = doClientAdminReq(t, hc, http.MethodGet, base+"/api/v1/status", "", auth, "", "")
	if err := json.Unmarshal([]byte(body), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.LogLevel != "debug" {
		t.Fatalf("snap.LogLevel = %q, want debug", snap.LogLevel)
	}

	// 5. GET /api/v1/logs supports since_seq, level, limit, privacy, and redacts PSK + admin token.
	cl.LogStore().Logger("client").Info("adm-marker-1", "token", st.Token)
	cl.LogStore().Logger("client").Info("adm-marker-2", "psk", secretPSK)
	cl.LogStore().Logger("client").Debug("adm-marker-3-debug")

	resp, body = doClientAdminReq(t, hc, http.MethodGet, base+"/api/v1/logs", "", auth, "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/logs = %d, want 200", resp.StatusCode)
	}
	if strings.Contains(body, secretPSK) || strings.Contains(body, st.Token) {
		t.Fatalf("logs leaked secret: %s", body)
	}
	var allLogs []obs.LogEntry
	if err := json.Unmarshal([]byte(body), &allLogs); err != nil {
		t.Fatalf("decode logs: %v", err)
	}
	var marker1Seq uint64
	for _, e := range allLogs {
		if e.Message == "adm-marker-1" {
			marker1Seq = e.Seq
			break
		}
	}
	if marker1Seq == 0 {
		t.Fatalf("adm-marker-1 not found in %+v", allLogs)
	}

	resp, body = doClientAdminReq(t, hc, http.MethodGet, base+"/api/v1/logs?since_seq="+strconv.FormatUint(marker1Seq, 10)+"&level=info&limit=1", "", auth, "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET logs since_seq = %d", resp.StatusCode)
	}
	var page []obs.LogEntry
	if err := json.Unmarshal([]byte(body), &page); err != nil {
		t.Fatal(err)
	}
	if len(page) != 1 || page[0].Message != "adm-marker-2" {
		t.Fatalf("paged logs = %+v, want [adm-marker-2]", page)
	}

	resp, _ = doClientAdminReq(t, hc, http.MethodGet, base+"/api/v1/logs?since_seq=-1", "", auth, "", "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad since_seq = %d, want 400", resp.StatusCode)
	}

	// 6. POST /api/v1/reconnect triggers reconnect and increments ReconnectCount.
	beforeReconn := snap.ReconnectCount
	resp, _ = doClientAdminReq(t, hc, http.MethodPost, base+"/api/v1/reconnect", "", auth, "application/json", "{}")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/reconnect = %d, want 200", resp.StatusCode)
	}
	resp, body = doClientAdminReq(t, hc, http.MethodGet, base+"/api/v1/status", "", auth, "", "")
	_ = json.Unmarshal([]byte(body), &snap)
	if snap.ReconnectCount <= beforeReconn {
		t.Fatalf("ReconnectCount did not increment (%d -> %d)", beforeReconn, snap.ReconnectCount)
	}

	// 7. POST /api/v1/diag-export returns redacted DiagnosticBundle JSON.
	resp, body = doClientAdminReq(t, hc, http.MethodPost, base+"/api/v1/diag-export", "", auth, "application/json", `{"privacy":true}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/diag-export = %d, want 200; body=%s", resp.StatusCode, body)
	}
	if strings.Contains(body, secretPSK) || strings.Contains(body, st.Token) {
		t.Fatalf("diag-export leaked secret: %s", body)
	}
	var bundle DiagnosticBundle
	if err := json.Unmarshal([]byte(body), &bundle); err != nil {
		t.Fatalf("unmarshal diag bundle: %v", err)
	}
	if !bundle.Config.PrivacyRedacted || bundle.Config.ServerAddr != "<redacted-host>:1" || bundle.Build.Version != "v1.8.0-test" {
		t.Fatalf("unexpected diag bundle: config=%+v build=%+v", bundle.Config, bundle.Build)
	}

	// 8. POST /api/v1/shutdown responds 200 OK and asynchronously closes Client and removes state file.
	resp, body = doClientAdminReq(t, hc, http.MethodPost, base+"/api/v1/shutdown", "", auth, "application/json", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/shutdown = %d, want 200; body=%s", resp.StatusCode, body)
	}
	select {
	case <-cl.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Client.Done() after POST /api/v1/shutdown")
	}
	if err := cl.Close(); err != nil {
		t.Fatalf("post-shutdown Close(): %v", err)
	}
	closed = true
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("statePath still exists after shutdown: %v", err)
	}

	// SOCKS5 listener must be closed too.
	if conn, err := net.DialTimeout("tcp", st.SOCKSAddr, 200*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatal("SOCKS5 listener still accepting connections after shutdown")
	}
}

func TestClientAdminStateFileConflictAndStaleCleanup(t *testing.T) {
	t.Parallel()

	// Spawn a live helper child process to own a state file.
	conflictPath := filepath.Join(t.TempDir(), "conflict", adminapi.ClientStateFile)
	liveCmd := exec.Command(os.Args[0], "-test.run=^TestClientAdminHelperProcess$")
	liveCmd.Env = append(os.Environ(), "RDP_BROKER_CLIENT_TEST_HELPER=1")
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

	lease, err := adminapi.AcquireRuntimeState(conflictPath, adminapi.RuntimeState{
		PID:       liveCmd.Process.Pid,
		AdminAddr: "127.0.0.1:19991",
		Token:     "live-other-token",
	})
	if err != nil {
		t.Fatalf("seed live state: %v", err)
	}
	releaseLease := func() {
		if lease != nil {
			_ = lease.Release()
			lease = nil
		}
	}
	defer releaseLease()

	clConflict := New(Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("conflict-psk"),
		Insecure:   true,
		AdminAddr:  "127.0.0.1:0",
		StateFile:  conflictPath,
		Logger:     log.New(io.Discard, "", 0),
	})
	if err := clConflict.Start(); !errors.Is(err, adminapi.ErrAlreadyRunning) {
		_ = clConflict.Close()
		t.Fatalf("Start(clConflict) = %v, want ErrAlreadyRunning", err)
	}
	_ = clConflict.Close()

	// Stop child and release lease, then verify Start() takes over cleanly.
	releaseLease()
	stopChild()
	clTakeover := New(Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("takeover-psk"),
		Insecure:   true,
		AdminAddr:  "127.0.0.1:0",
		StateFile:  conflictPath,
		Logger:     log.New(io.Discard, "", 0),
	})
	if err := clTakeover.Start(); err != nil {
		t.Fatalf("Start(clTakeover) with stale state: %v", err)
	}
	defer clTakeover.Close()

	st, err := adminapi.ReadRuntimeState(conflictPath)
	if err != nil {
		t.Fatalf("ReadRuntimeState: %v", err)
	}
	if st.PID != os.Getpid() || st.Token == "live-other-token" {
		t.Fatalf("expected replaced state file, got %+v", st)
	}
}

func TestClientAdminHelperProcess(t *testing.T) {
	if os.Getenv("RDP_BROKER_CLIENT_TEST_HELPER") != "1" {
		return
	}
	var buf [1]byte
	_, _ = os.Stdin.Read(buf[:])
	os.Exit(0)
}

func TestClientAdminLoopbackHostAndBearerAuthViaHTTPTest(t *testing.T) {
	t.Parallel()
	const tok = "client-loopback-token"

	cl := New(Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("psk-lb"),
		Insecure:   true,
		AdminAddr:  "127.0.0.1:0",
		AdminToken: tok,
		Logger:     log.New(io.Discard, "", 0),
	})
	defer cl.Close()

	host, err := cl.newAdminHost("")
	if err != nil {
		t.Fatalf("newAdminHost: %v", err)
	}
	handler := host.Handler()

	// Foreign Host header is rejected with 403 Forbidden (DNS rebinding protection).
	reqHost := httptest.NewRequest(http.MethodGet, "http://client-host.example:9090/api/v1/status", nil)
	reqHost.Header.Set("Authorization", "Bearer "+tok)
	recHost := httptest.NewRecorder()
	handler.ServeHTTP(recHost, reqHost)
	if recHost.Code != http.StatusForbidden {
		t.Fatalf("foreign Host = %d, want 403", recHost.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/api/v1/status", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated loopback = %d, want 401", rec.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/api/v1/status", nil)
	req2.Header.Set("Authorization", "Bearer "+tok)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("authenticated loopback = %d, want 200", rec2.Code)
	}
}

func TestClientAdminPreflightAndSpeedTestConcurrencyAndCancel(t *testing.T) {
	t.Parallel()

	// Tarpit server accepts TCP connections and stalls so preflight/speedtest stay in flight until canceled.
	tarpitLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tarpitLn.Close()

	var tarpitMu sync.Mutex
	var tarpitConns []net.Conn
	accepted := make(chan struct{}, 8)
	go func() {
		for {
			c, err := tarpitLn.Accept()
			if err != nil {
				return
			}
			tarpitMu.Lock()
			tarpitConns = append(tarpitConns, c)
			tarpitMu.Unlock()
			select {
			case accepted <- struct{}{}:
			default:
			}
		}
	}()
	defer func() {
		tarpitMu.Lock()
		for _, c := range tarpitConns {
			_ = c.Close()
		}
		tarpitMu.Unlock()
	}()

	const tok = "admin-concurrency-token"
	statePath := filepath.Join(t.TempDir(), adminapi.ClientStateFile)
	cl := New(Config{
		ServerAddr: tarpitLn.Addr().String(),
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("concurrency-psk"),
		Insecure:   true,
		AdminAddr:  "127.0.0.1:0",
		StateFile:  statePath,
		AdminToken: tok,
		Logger:     log.New(io.Discard, "", 0),
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer cl.Close()

	hc := testutil.AdminTLSClient(t, statePath)
	base := "https://" + cl.AdminAddr().String()
	auth := "Bearer " + tok

	// Validation errors reject with 400 without holding lock.
	resp, _ := doClientAdminReq(t, hc, http.MethodPost, base+"/api/v1/preflight", "", auth, "application/json", `{"target":"bad-target-no-port"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid preflight target = %d, want 400", resp.StatusCode)
	}
	resp, _ = doClientAdminReq(t, hc, http.MethodPost, base+"/api/v1/speedtest", "", auth, "application/json", `{"download_bytes":-10}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid speedtest bytes = %d, want 400", resp.StatusCode)
	}

	// Drain initial eager connect tarpit hit if any.
	drainAccepted := func() {
		for {
			select {
			case <-accepted:
			default:
				return
			}
		}
	}
	drainAccepted()

	// Start streaming POST /api/v1/speedtest; verify NDJSON header + immediate Phase 1 progress flush.
	streamCtx, cancelStream := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(streamCtx, http.MethodPost, base+"/api/v1/speedtest", strings.NewReader(`{"skip_upload":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", "application/json")
	streamClient := testutil.AdminTLSClient(t, statePath)
	streamClient.Timeout = 0
	defer streamClient.CloseIdleConnections()

	streamResp, err := streamClient.Do(req)
	if err != nil {
		cancelStream()
		t.Fatalf("POST /api/v1/speedtest: %v", err)
	}
	defer streamResp.Body.Close()
	if streamResp.StatusCode != http.StatusOK {
		cancelStream()
		t.Fatalf("POST /api/v1/speedtest status = %d, want 200", streamResp.StatusCode)
	}
	if ct := streamResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-ndjson") {
		cancelStream()
		t.Fatalf("Content-Type = %q, want application/x-ndjson", ct)
	}

	scanner := bufio.NewScanner(streamResp.Body)
	if !scanner.Scan() {
		cancelStream()
		t.Fatalf("expected flushed phase 1 NDJSON line, err=%v", scanner.Err())
	}
	var ev SpeedTestStreamEvent
	if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
		cancelStream()
		t.Fatalf("unmarshal NDJSON line %q: %v", scanner.Text(), err)
	}
	if ev.Type != "progress" || ev.Progress == nil || ev.Progress.Phase != 1 || ev.Progress.Total != 3 {
		cancelStream()
		t.Fatalf("unexpected phase 1 NDJSON event: %+v", ev)
	}

	// While speedtest is active, both preflight and speedtest must return 409 Conflict.
	respBusy1, _ := doClientAdminReq(t, hc, http.MethodPost, base+"/api/v1/preflight", "", auth, "application/json", "{}")
	if respBusy1.StatusCode != http.StatusConflict {
		cancelStream()
		t.Fatalf("concurrent preflight during speedtest = %d, want 409", respBusy1.StatusCode)
	}
	respBusy2, _ := doClientAdminReq(t, hc, http.MethodPost, base+"/api/v1/speedtest", "", auth, "application/json", "{}")
	if respBusy2.StatusCode != http.StatusConflict {
		cancelStream()
		t.Fatalf("concurrent speedtest during speedtest = %d, want 409", respBusy2.StatusCode)
	}

	// Cancel the streaming HTTP request and verify the lock is released promptly.
	cancelStream()
	_ = streamResp.Body.Close()

	var preflightBody string
	deadline := time.Now().Add(3 * time.Second)
	for {
		r, b := doClientAdminReq(t, hc, http.MethodPost, base+"/api/v1/preflight", "", auth, "application/json", `{"timeout":50000000}`)
		if r.StatusCode == http.StatusOK {
			preflightBody = b
			break
		}
		if r.StatusCode != http.StatusConflict {
			t.Fatalf("unexpected post-cancel preflight status = %d: %s", r.StatusCode, b)
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for canceled speedtest to release active-test lock")
		}
		time.Sleep(20 * time.Millisecond)
	}

	var preRep PreflightReport
	if err := json.Unmarshal([]byte(preflightBody), &preRep); err != nil {
		t.Fatalf("unmarshal preflight report: %v", err)
	}
	if len(preRep.Stages) != 5 || preRep.Stages[0].Status != PreflightPass || preRep.Stages[1].Status != PreflightFail {
		t.Fatalf("unexpected preflight report against tarpit: %+v", preRep)
	}

	// Reverse direction: in-flight preflight must also block concurrent speedtest with 409 Conflict.
	drainAccepted()
	preCtx, cancelPre := context.WithCancel(context.Background())
	preReq, _ := http.NewRequestWithContext(preCtx, http.MethodPost, base+"/api/v1/preflight", strings.NewReader(`{"timeout":5000000000}`))
	preReq.Header.Set("Authorization", auth)
	preReq.Header.Set("Content-Type", "application/json")
	preClient := testutil.AdminTLSClient(t, statePath)
	preClient.Timeout = 0
	defer preClient.CloseIdleConnections()

	preDone := make(chan int, 1)
	go func() {
		r, err := preClient.Do(preReq)
		if err != nil {
			preDone <- -1
			return
		}
		_ = r.Body.Close()
		preDone <- r.StatusCode
	}()

	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		cancelPre()
		t.Fatal("preflight never dialed tarpit")
	}

	respSpeedBusy, _ := doClientAdminReq(t, hc, http.MethodPost, base+"/api/v1/speedtest", "", auth, "application/json", "{}")
	if respSpeedBusy.StatusCode != http.StatusConflict {
		cancelPre()
		t.Fatalf("concurrent speedtest during preflight = %d, want 409", respSpeedBusy.StatusCode)
	}
	cancelPre()
	<-preDone
}

type failOnFirstEventWriteRW struct {
	header   http.Header
	writes   atomic.Int32
	deadline time.Time
}

func (w *failOnFirstEventWriteRW) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *failOnFirstEventWriteRW) WriteHeader(int) {}

func (w *failOnFirstEventWriteRW) Write(p []byte) (int, error) {
	if w.writes.Add(1) >= 1 {
		return 0, errors.New("simulated client disconnect")
	}
	return len(p), nil
}

func (w *failOnFirstEventWriteRW) Flush() {}

func (w *failOnFirstEventWriteRW) SetWriteDeadline(t time.Time) error {
	w.deadline = t
	return nil
}

func TestHandleAdminSpeedTestRejectsOversizedAndCancelsOnWriteError(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Hold connection open without answering X.224 so speedtest blocks until canceled.
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()

	cl := New(Config{
		ServerAddr: ln.Addr().String(),
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("speedtest-write-err-psk"),
		Insecure:   true,
		Logger:     log.New(io.Discard, "", 0),
	})
	defer cl.Close()

	// 1. Oversized options return 400 Bad Request before running.
	rec := httptest.NewRecorder()
	badReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/speedtest", strings.NewReader(`{"multi_streams":99}`))
	badReq.Header.Set("Content-Type", "application/json")
	cl.handleAdminSpeedTest(rec, badReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized speedtest status = %d, want 400", rec.Code)
	}

	// 2. Write failure during NDJSON event write cancels the speedtest promptly and sets a non-zero write deadline.
	rw := &failOnFirstEventWriteRW{}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/speedtest", strings.NewReader(`{"timeout":30000000000}`))
	req.Header.Set("Content-Type", "application/json")
	done := make(chan struct{})
	go func() {
		defer close(done)
		cl.handleAdminSpeedTest(rw, req)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("handleAdminSpeedTest did not cancel promptly after write error")
	}
	if rw.deadline.IsZero() {
		t.Fatal("expected bounded non-zero write deadline during handleAdminSpeedTest")
	}
	if cl.activeTest.Load() {
		t.Fatal("activeTest lock remained held after write-error cancellation")
	}
}

func TestHandleAdminShutdownRestartQueryAndBody(t *testing.T) {
	t.Parallel()

	t.Run("invalid_query_returns_400_without_stopping", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), adminapi.ClientStateFile)
		cl := New(Config{
			ServerAddr: "127.0.0.1:1",
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        []byte("shutdown-query-psk"),
			Insecure:   true,
			AdminAddr:  "127.0.0.1:0",
			StateFile:  statePath,
			Logger:     log.New(io.Discard, "", 0),
		})
		if err := cl.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer cl.Close()

		hc := testutil.AdminTLSClient(t, statePath)
		base := "https://" + cl.AdminAddr().String()
		auth := "Bearer " + cl.adminToken
		resp, _ := doClientAdminReq(t, hc, http.MethodPost, base+"/api/v1/shutdown?restart=maybe", "", auth, "application/json", "")
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST /api/v1/shutdown?restart=maybe = %d, want 400", resp.StatusCode)
		}
		if cl.RestartRequested() {
			t.Fatal("RestartRequested() = true after invalid query")
		}
		select {
		case <-cl.Done():
			t.Fatal("client closed after invalid ?restart query")
		default:
		}
	})

	for _, tc := range []struct {
		name        string
		query       string
		body        string
		wantRestart bool
	}{
		{name: "query_true_empty_body", query: "?restart=true", body: "", wantRestart: true},
		{name: "query_1_empty_body", query: "?restart=1", body: "", wantRestart: true},
		{name: "query_false_empty_body", query: "?restart=false", body: "", wantRestart: false},
		{name: "json_body_true", query: "", body: `{"restart":true}`, wantRestart: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statePath := filepath.Join(t.TempDir(), adminapi.ClientStateFile)
			cl := New(Config{
				ServerAddr: "127.0.0.1:1",
				SOCKSAddr:  "127.0.0.1:0",
				PSK:        []byte("shutdown-query-psk"),
				Insecure:   true,
				AdminAddr:  "127.0.0.1:0",
				StateFile:  statePath,
				Logger:     log.New(io.Discard, "", 0),
			})
			if err := cl.Start(); err != nil {
				t.Fatalf("Start: %v", err)
			}
			defer cl.Close()

			hc := testutil.AdminTLSClient(t, statePath)
			base := "https://" + cl.AdminAddr().String()
			auth := "Bearer " + cl.adminToken
			resp, raw := doClientAdminReq(t, hc, http.MethodPost, base+"/api/v1/shutdown"+tc.query, "", auth, "application/json", tc.body)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, raw)
			}
			var got struct {
				OK      bool `json:"ok"`
				Restart bool `json:"restart"`
			}
			if err := json.Unmarshal([]byte(raw), &got); err != nil {
				t.Fatalf("unmarshal response: %v", err)
			}
			if !got.OK || got.Restart != tc.wantRestart {
				t.Fatalf("response = %+v, want ok=true restart=%v", got, tc.wantRestart)
			}
			select {
			case <-cl.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for Client.Done()")
			}
			if cl.RestartRequested() != tc.wantRestart {
				t.Fatalf("RestartRequested() = %v, want %v", cl.RestartRequested(), tc.wantRestart)
			}
		})
	}
}

func TestClientConfigRejectsWhitespaceAdminTokenAndNewTrims(t *testing.T) {
	cfg := Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("whitespace-client-psk"),
		Insecure:   true,
		AdminAddr:  "127.0.0.1:0",
		AdminToken: "   \t\n ",
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("Config.Validate() succeeded with whitespace-only AdminToken, want error")
	}
	cl := New(cfg)
	if cl.adminToken == "" || strings.TrimSpace(cl.adminToken) == "" {
		t.Fatalf("New() failed to generate token for whitespace-only AdminToken: %q", cl.adminToken)
	}
	cfgPadded := cfg
	cfgPadded.AdminToken = "  padded-token \n"
	if err := cfgPadded.Validate(); err != nil {
		t.Fatalf("Config.Validate(padded): %v", err)
	}
	clPadded := New(cfgPadded)
	if clPadded.adminToken != "padded-token" {
		t.Fatalf("New() trimmed adminToken = %q, want %q", clPadded.adminToken, "padded-token")
	}
}

func TestClientAdminPreflightRejectsOverCapTimeout(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), adminapi.ClientStateFile)
	cl := New(Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("preflight-cap-psk"),
		Insecure:   true,
		AdminAddr:  "127.0.0.1:0",
		StateFile:  statePath,
		AdminToken: "preflight-cap-token",
		Logger:     log.New(io.Discard, "", 0),
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer cl.Close()

	hc := testutil.AdminTLSClient(t, statePath)
	base := "https://" + cl.AdminAddr().String()
	overCap := (MaxPreflightTimeout + time.Second).String()
	// time.Duration JSON unmarshals nanoseconds.
	body := fmt.Sprintf(`{"timeout":%d}`, MaxPreflightTimeout+time.Second)
	resp, raw := doClientAdminReq(t, hc, http.MethodPost, base+"/api/v1/preflight", "", "Bearer preflight-cap-token", "application/json", body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST /api/v1/preflight (%s) status = %d, want 400; body=%s", overCap, resp.StatusCode, raw)
	}
}
