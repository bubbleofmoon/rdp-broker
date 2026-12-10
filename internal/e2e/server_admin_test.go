package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

func adminGet(t *testing.T, url, bearer string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	hc := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	defer hc.CloseIdleConnections()
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

func TestE2EServerTelemetryAdminPprofAndTeardown(t *testing.T) {
	runCycle := func() {
		const adminToken = "e2e-admin-bearer-token"
		logger, _ := newLogger(t)
		decoyAddr, dec := startDecoy(t)

		srv, err := server.New(server.Config{
			ListenAddr:   "127.0.0.1:0",
			FallbackAddr: decoyAddr,
			PSK:          testPSK,
			AdminAddr:    "127.0.0.1:0",
			AdminToken:   adminToken,
			Pprof:        true,
			Logger:       logger,
		})
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("server.Start: %v", err)
		}
		closedSrv := false
		defer func() {
			if !closedSrv {
				_ = srv.Close()
			}
		}()

		cl := client.New(client.Config{
			ServerAddr: srv.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			Insecure:   true,
			Logger:     logger,
		})
		if err := cl.Start(); err != nil {
			t.Fatalf("client.Start: %v", err)
		}
		closedCli := false
		defer func() {
			if !closedCli {
				_ = cl.Close()
			}
		}()

		// 1. Trigger an egress ACL block (AllowPrivate=false) to confirm active session
		// establishment and increment egress_blocked.
		if rep := socksConnectExpectReply(t, cl.Addr().String(), 0x01, net.IPv4(127, 0, 0, 1).To4(), 80); rep == 0x00 {
			t.Fatal("expected loopback SOCKS5 dial to be blocked by egress ACL")
		}

		// 2. Send a non-TLS X.224 probe and an invalid-HMAC ClientHello probe and verify decoy parity.
		legacyConn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = legacyConn.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = legacyConn.Write([]byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00})
		legacyCC := make([]byte, len(proto.X224ConnConfirm))
		if _, err := io.ReadFull(legacyConn, legacyCC); err != nil {
			_ = legacyConn.Close()
			t.Fatalf("read legacy CC: %v", err)
		}
		_, _ = legacyConn.Write([]byte{0x03, 0x00, 0x00, 0x07, 0x02, 0xf0, 0x80})
		legacyReply := make([]byte, len("DECOY-BANNER"))
		if _, err := io.ReadFull(legacyConn, legacyReply); err != nil || string(legacyReply) != "DECOY-BANNER" {
			_ = legacyConn.Close()
			t.Fatalf("legacy decoy reply = %q err=%v, want DECOY-BANNER", legacyReply, err)
		}
		_ = legacyConn.Close()

		badKnockConn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = badKnockConn.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = badKnockConn.Write(proto.X224ConnReq)
		cc := make([]byte, len(proto.X224ConnConfirm))
		if _, err := io.ReadFull(badKnockConn, cc); err != nil {
			_ = badKnockConn.Close()
			t.Fatal(err)
		}
		_, _ = badKnockConn.Write(bogusClientHello())
		knockReply := make([]byte, len("DECOY-BANNER"))
		if _, err := io.ReadFull(badKnockConn, knockReply); err != nil || string(knockReply) != "DECOY-BANNER" {
			_ = badKnockConn.Close()
			t.Fatalf("failed-knock decoy reply = %q err=%v, want DECOY-BANNER", knockReply, err)
		}
		_ = badKnockConn.Close()
		if dec.Hits() < 2 {
			t.Fatalf("decoy hits = %d, want >= 2", dec.Hits())
		}

		// 4. Verify /api/v1/status reflects live telemetry and never leaks secrets.
		base := "http://" + srv.AdminAddr().String()
		resp, _ := adminGet(t, base+"/api/v1/status", "")
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated /api/v1/status = %d, want 401", resp.StatusCode)
		}

		var snap server.ServerStatusSnapshot
		deadline := time.Now().Add(3 * time.Second)
		for {
			r, body := adminGet(t, base+"/api/v1/status", adminToken)
			if r.StatusCode != http.StatusOK {
				t.Fatalf("GET /api/v1/status = %d", r.StatusCode)
			}
			if strings.Contains(body, string(testPSK)) || strings.Contains(body, adminToken) {
				t.Fatalf("status JSON leaked secret: %s", body)
			}
			if err := json.Unmarshal([]byte(body), &snap); err != nil {
				t.Fatalf("unmarshal status JSON: %v", err)
			}
			if snap.Version != version.Version {
				t.Fatalf("status Version = %q, want %q", snap.Version, version.Version)
			}
			if snap.ActiveSessions >= 1 &&
				snap.Knocks.OK >= 1 &&
				snap.Knocks.InvalidHMAC >= 1 &&
				snap.DecoySplices.NonTLSX224 >= 1 &&
				snap.DecoySplices.FailedKnock >= 1 &&
				snap.EgressBlocked >= 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for expected status telemetry, got %+v", snap)
			}
			time.Sleep(25 * time.Millisecond)
		}

		// 3. Verify /api/v1/logs and /debug/pprof/
		rLogs, logsBody := adminGet(t, base+"/api/v1/logs?level=warn&limit=20", adminToken)
		if rLogs.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/logs = %d", rLogs.StatusCode)
		}
		if strings.Contains(logsBody, string(testPSK)) || strings.Contains(logsBody, adminToken) {
			t.Fatalf("logs JSON leaked secret: %s", logsBody)
		}
		var entries []obs.LogEntry
		if err := json.Unmarshal([]byte(logsBody), &entries); err != nil {
			t.Fatalf("unmarshal logs JSON: %v", err)
		}
		if len(entries) == 0 {
			t.Fatal("expected non-empty warn logs")
		}

		rPprofUnauth, _ := adminGet(t, base+"/debug/pprof/", "")
		if rPprofUnauth.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET /debug/pprof/ = %d, want 401", rPprofUnauth.StatusCode)
		}
		rPprof, pprofBody := adminGet(t, base+"/debug/pprof/", adminToken)
		if rPprof.StatusCode != http.StatusOK || !strings.Contains(pprofBody, "goroutine") {
			t.Fatalf("GET /debug/pprof/ = %d", rPprof.StatusCode)
		}
		rCmdline, _ := adminGet(t, base+"/debug/pprof/cmdline", adminToken)
		if rCmdline.StatusCode != http.StatusNotFound {
			t.Fatalf("GET /debug/pprof/cmdline = %d, want 404", rCmdline.StatusCode)
		}

		// 6. Clean teardown leaves zero leaked rdp-broker goroutines.
		if err := cl.Close(); err != nil {
			t.Fatalf("cl.Close: %v", err)
		}
		closedCli = true
		if err := srv.Close(); err != nil {
			t.Fatalf("srv.Close: %v", err)
		}
		closedSrv = true
	}

	// Warm up one-time global stdlib pools before capturing baseline.
	runCycle()
	baseline := runtime.NumGoroutine() + 2 // tolerate startDecoy listener registered on t.Cleanup

	runCycle()
	assertNoGoroutineLeak(t, baseline)
}

func TestE2EServerAdminSinceSeqStateFileAndLeak(t *testing.T) {
	runCycle := func() {
		logger, _ := newLogger(t)
		statePath := filepath.Join(t.TempDir(), "state", adminapi.ServerStateFile)

		srv, err := server.New(server.Config{
			ListenAddr: "127.0.0.1:0",
			PSK:        testPSK,
			AdminAddr:  "127.0.0.1:0",
			StateFile:  statePath,
			LogLevel:   "info",
			Logger:     logger,
		})
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("server.Start: %v", err)
		}
		closedSrv := false
		defer func() {
			if !closedSrv {
				_ = srv.Close()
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
		if st.PID != os.Getpid() || st.AdminAddr != srv.AdminAddr().String() || len(st.Token) != 64 {
			t.Fatalf("unexpected RuntimeState: %+v", st)
		}

		base := "http://" + st.AdminAddr

		// Unauthenticated loopback GET /api/v1/status and /api/v1/logs reject with 401;
		// per-boot Bearer token from RuntimeState authorizes both.
		if respUnauth, _ := adminGet(t, base+"/api/v1/status", ""); respUnauth.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET /api/v1/status = %d, want 401", respUnauth.StatusCode)
		}
		if respUnauthLogs, _ := adminGet(t, base+"/api/v1/logs", ""); respUnauthLogs.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET /api/v1/logs = %d, want 401", respUnauthLogs.StatusCode)
		}
		respStatus, statusBody := adminGet(t, base+"/api/v1/status", st.Token)
		if respStatus.StatusCode != http.StatusOK {
			t.Fatalf("authenticated GET /api/v1/status = %d, want 200", respStatus.StatusCode)
		}
		if strings.Contains(statusBody, string(testPSK)) || strings.Contains(statusBody, st.Token) {
			t.Fatalf("status leaked secret: %s", statusBody)
		}

		// Log sequence cursor pagination + redaction across live log emissions.
		srv.LogStore().Logger("server").Info("e2e-cursor-1", "token", st.Token)
		srv.LogStore().Logger("server").Info("e2e-cursor-2", "psk", string(testPSK))
		srv.LogStore().Logger("server").Info("e2e-cursor-3")

		rAll, bodyAll := adminGet(t, base+"/api/v1/logs", st.Token)
		if rAll.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/logs = %d, want 200", rAll.StatusCode)
		}
		if strings.Contains(bodyAll, string(testPSK)) || strings.Contains(bodyAll, st.Token) {
			t.Fatalf("logs leaked secret: %s", bodyAll)
		}
		var allEntries []obs.LogEntry
		if err := json.Unmarshal([]byte(bodyAll), &allEntries); err != nil {
			t.Fatalf("decode all logs: %v", err)
		}
		var cursor1 uint64
		for _, e := range allEntries {
			if e.Message == "e2e-cursor-1" {
				cursor1 = e.Seq
				break
			}
		}
		if cursor1 == 0 {
			t.Fatalf("e2e-cursor-1 not found in logs: %+v", allEntries)
		}

		rPage, bodyPage := adminGet(t, base+"/api/v1/logs?since_seq="+strconv.FormatUint(cursor1, 10)+"&limit=1", st.Token)
		if rPage.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/logs?since_seq = %d, want 200", rPage.StatusCode)
		}
		if strings.Contains(bodyPage, string(testPSK)) || strings.Contains(bodyPage, st.Token) {
			t.Fatalf("paged logs leaked secret: %s", bodyPage)
		}
		var page []obs.LogEntry
		if err := json.Unmarshal([]byte(bodyPage), &page); err != nil {
			t.Fatalf("decode paged logs: %v", err)
		}
		if len(page) != 1 || page[0].Message != "e2e-cursor-2" || page[0].Seq <= cursor1 {
			t.Fatalf("paged logs = %+v, want [e2e-cursor-2] with seq > %d", page, cursor1)
		}

		// Non-legacy routes always require the per-boot Bearer token.
		hc := &http.Client{
			Timeout:   3 * time.Second,
			Transport: &http.Transport{DisableKeepAlives: true},
		}
		defer hc.CloseIdleConnections()
		reqUnauth, _ := http.NewRequest(http.MethodPost, base+"/api/v1/link", nil)
		respUnauth, err := hc.Do(reqUnauth)
		if err != nil {
			t.Fatalf("POST /api/v1/link unauth: %v", err)
		}
		_ = respUnauth.Body.Close()
		if respUnauth.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated POST /api/v1/link = %d, want 401", respUnauth.StatusCode)
		}

		if err := srv.Close(); err != nil {
			t.Fatalf("srv.Close: %v", err)
		}
		closedSrv = true
		if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("statePath still exists after Close(): %v", err)
		}
	}

	// Warm up one-time pools before baseline.
	runCycle()
	baseline := runtime.NumGoroutine()

	runCycle()
	assertNoGoroutineLeak(t, baseline)
}

func TestE2EServerAdminLogLevelLinkAndLeak(t *testing.T) {
	runCycle := func() {
		logger, _ := newLogger(t)
		statePath := filepath.Join(t.TempDir(), "state", adminapi.ServerStateFile)

		srv, err := server.New(server.Config{
			ListenAddr: "127.0.0.1:0",
			PublicHost: "e2e-edge.example.test",
			PSK:        testPSK,
			AdminAddr:  "127.0.0.1:0",
			StateFile:  statePath,
			LogLevel:   "info",
			Logger:     logger,
		})
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("server.Start: %v", err)
		}
		closedSrv := false
		defer func() {
			if !closedSrv {
				_ = srv.Close()
			}
		}()

		st, err := adminapi.ReadRuntimeState(statePath)
		if err != nil {
			t.Fatalf("ReadRuntimeState: %v", err)
		}
		base := "http://" + st.AdminAddr
		hc := &http.Client{
			Timeout:   3 * time.Second,
			Transport: &http.Transport{DisableKeepAlives: true},
		}
		defer hc.CloseIdleConnections()

		// Unauthenticated POST /api/v1/log-level and /api/v1/link must return 401.
		for _, p := range []string{"/api/v1/log-level", "/api/v1/link"} {
			req, _ := http.NewRequest(http.MethodPost, base+p, strings.NewReader(`{}`))
			req.Header.Set("Content-Type", "application/json")
			resp, err := hc.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("unauthenticated POST %s = %d, want 401", p, resp.StatusCode)
			}
		}

		// Authenticated POST /api/v1/log-level updates level reflected in GET /api/v1/status.
		reqLvl, _ := http.NewRequest(http.MethodPost, base+"/api/v1/log-level", strings.NewReader(`{"level":"debug"}`))
		reqLvl.Header.Set("Authorization", "Bearer "+st.Token)
		reqLvl.Header.Set("Content-Type", "application/json")
		respLvl, err := hc.Do(reqLvl)
		if err != nil {
			t.Fatal(err)
		}
		lvlBody, _ := io.ReadAll(respLvl.Body)
		_ = respLvl.Body.Close()
		if respLvl.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/v1/log-level = %d, want 200", respLvl.StatusCode)
		}
		var lvlOut struct {
			OK       bool   `json:"ok"`
			Level    string `json:"level"`
			LogLevel string `json:"log_level"`
		}
		if err := json.Unmarshal(lvlBody, &lvlOut); err != nil || !lvlOut.OK || lvlOut.Level != "debug" || lvlOut.LogLevel != "debug" {
			t.Fatalf("unexpected POST /api/v1/log-level response: %q err=%v", string(lvlBody), err)
		}

		_, statusBody := adminGet(t, base+"/api/v1/status", st.Token)
		if strings.Contains(statusBody, string(testPSK)) || strings.Contains(statusBody, "rdpbroker://") {
			t.Fatalf("GET /api/v1/status leaked secret: %s", statusBody)
		}
		var snap server.ServerStatusSnapshot
		if err := json.Unmarshal([]byte(statusBody), &snap); err != nil {
			t.Fatal(err)
		}
		if snap.LogLevel != "debug" || snap.PublicHost != "e2e-edge.example.test" || !snap.LinkAvailable {
			t.Fatalf("unexpected status snapshot: %+v", snap)
		}

		// Authenticated POST /api/v1/link returns valid rdpbroker:// link and logs remain secret-free.
		reqLink, _ := http.NewRequest(http.MethodPost, base+"/api/v1/link", strings.NewReader(`{}`))
		reqLink.Header.Set("Authorization", "Bearer "+st.Token)
		reqLink.Header.Set("Content-Type", "application/json")
		respLink, err := hc.Do(reqLink)
		if err != nil {
			t.Fatal(err)
		}
		linkRaw, _ := io.ReadAll(respLink.Body)
		_ = respLink.Body.Close()
		if respLink.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/v1/link = %d, body=%s", respLink.StatusCode, linkRaw)
		}
		var linkOut struct {
			Link       string `json:"link"`
			PublicHost string `json:"public_host"`
		}
		if err := json.Unmarshal(linkRaw, &linkOut); err != nil {
			t.Fatal(err)
		}
		parsed, err := proto.ParseConnectionLink(linkOut.Link)
		if err != nil {
			t.Fatalf("ParseConnectionLink: %v", err)
		}
		_, listenPort, _ := net.SplitHostPort(srv.Addr().String())
		if parsed.ServerAddr != "e2e-edge.example.test:"+listenPort || string(parsed.PSK) != string(testPSK) {
			t.Fatalf("unexpected parsed link: %+v", parsed)
		}

		srv.LogStore().Logger("server").Info("e2e link redaction check", "link", linkOut.Link)
		_, logsBody := adminGet(t, base+"/api/v1/logs", st.Token)
		if strings.Contains(logsBody, string(testPSK)) || strings.Contains(logsBody, "rdpbroker://") {
			t.Fatalf("GET /api/v1/logs leaked secret/link: %s", logsBody)
		}

		if err := srv.Close(); err != nil {
			t.Fatalf("srv.Close: %v", err)
		}
		closedSrv = true
	}

	runCycle()
	baseline := runtime.NumGoroutine()
	runCycle()
	assertNoGoroutineLeak(t, baseline)
}

type syncOutBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncOutBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncOutBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestE2EServerAttachPollRestartAndLeak(t *testing.T) {
	runCycle := func() {
		logger, _ := newLogger(t)
		statePath := filepath.Join(t.TempDir(), "state", adminapi.ServerStateFile)

		srv1, err := server.New(server.Config{
			ListenAddr: "127.0.0.1:0",
			PublicHost: "e2e-attach.example.test",
			PSK:        testPSK,
			AdminAddr:  "127.0.0.1:0",
			StateFile:  statePath,
			LogLevel:   "info",
			Logger:     logger,
		})
		if err != nil {
			t.Fatalf("srv1 server.New: %v", err)
		}
		if err := srv1.Start(); err != nil {
			t.Fatalf("srv1.Start: %v", err)
		}
		closedSrv1 := false
		defer func() {
			if !closedSrv1 {
				_ = srv1.Close()
			}
		}()

		st1, err := adminapi.ReadRuntimeState(statePath)
		if err != nil {
			t.Fatalf("ReadRuntimeState(srv1): %v", err)
		}

		remote, err := tui.NewRemoteServerBackend(adminapi.ClientConfig{
			AdminAddr:        st1.AdminAddr,
			Token:            st1.Token,
			StateFile:        statePath,
			AllowStateReload: true,
			Timeout:          2 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewRemoteServerBackend: %v", err)
		}
		defer remote.Close()

		ctx := context.Background()
		if err := remote.Sync(ctx); err != nil {
			t.Fatalf("initial remote.Poll: %v", err)
		}
		if disc, _ := remote.Disconnected(); disc {
			t.Fatal("expected Disconnected() == false after initial Poll")
		}
		if got := remote.Snapshot(); got.PublicHost != "e2e-attach.example.test" || got.ListenAddr != srv1.Addr().String() {
			t.Fatalf("unexpected initial remote snapshot: %+v", got)
		}

		// Verify incremental since_seq log sync with zero duplicates and zero secret leaks.
		srv1.LogStore().Logger("server").Info("e2e-attach-log-1", "token", st1.Token)
		if err := remote.Sync(ctx); err != nil {
			t.Fatalf("second remote.Poll: %v", err)
		}
		countAfterFirstSync := len(remote.LogStore().Entries())
		if err := remote.Sync(ctx); err != nil {
			t.Fatalf("idle remote.Poll: %v", err)
		}
		if len(remote.LogStore().Entries()) != countAfterFirstSync {
			t.Fatalf("duplicate entries appended on idle poll: got %d, want %d", len(remote.LogStore().Entries()), countAfterFirstSync)
		}
		for _, entry := range remote.LogStore().Entries() {
			line := entry.FormatPlain()
			if strings.Contains(line, string(testPSK)) || strings.Contains(line, st1.Token) {
				t.Fatalf("remote LogStore leaked secret: %s", line)
			}
		}

		// Verify live SetLogLevel (normalized by daemon) and BuildConnectionLink (both auto-resolved and explicit host override) over Admin API.
		if err := remote.SetLogLevel("DEBUG"); err != nil {
			t.Fatalf("remote.SetLogLevel(DEBUG): %v", err)
		}
		if got := remote.Snapshot().LogLevel; got != "debug" {
			t.Fatalf("remote.Snapshot().LogLevel = %q, want debug", got)
		}
		if srv1.Status().LogLevel != "debug" {
			t.Fatalf("srv1 LogLevel = %q, want debug", srv1.Status().LogLevel)
		}
		if err := remote.SetLogLevel("INFO"); err != nil {
			t.Fatalf("remote.SetLogLevel(INFO): %v", err)
		}
		if srv1.Status().LogLevel != "info" {
			t.Fatalf("srv1 LogLevel = %q, want info", srv1.Status().LogLevel)
		}
		link, err := remote.BuildConnectionLink("")
		if err != nil {
			t.Fatalf("remote.BuildConnectionLink: %v", err)
		}
		parsed, err := proto.ParseConnectionLink(link)
		if err != nil {
			t.Fatalf("ParseConnectionLink: %v", err)
		}
		_, port1, _ := net.SplitHostPort(srv1.Addr().String())
		if parsed.ServerAddr != "e2e-attach.example.test:"+port1 || string(parsed.PSK) != string(testPSK) {
			t.Fatalf("unexpected link: %+v", parsed)
		}
		overrideLink, err := remote.BuildConnectionLink("override.example.test:8443")
		if err != nil {
			t.Fatalf("remote.BuildConnectionLink(override): %v", err)
		}
		parsedOverride, err := proto.ParseConnectionLink(overrideLink)
		if err != nil {
			t.Fatalf("ParseConnectionLink(override): %v", err)
		}
		if parsedOverride.ServerAddr != "override.example.test:8443" || string(parsedOverride.PSK) != string(testPSK) || len(parsedOverride.CertPins) != 1 || parsedOverride.CertPins[0].String() != srv1.CertPin() {
			t.Fatalf("unexpected override link: %+v (want host=override.example.test:8443, pin=%s)", parsedOverride, srv1.CertPin())
		}

		// Launch RunServer in AttachMode, verify [q] detach footer, and detach cleanly without stopping srv1.
		var tuiOut syncOutBuf
		pr, pw := io.Pipe()
		tuiCtx, tuiCancel := context.WithTimeout(ctx, 3*time.Second)
		go func() {
			defer pw.Close()
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if strings.Contains(tuiOut.String(), "[q] detach") {
					break
				}
				time.Sleep(15 * time.Millisecond)
			}
			_, _ = io.WriteString(pw, "q")
		}()
		if err := tui.RunServer(tuiCtx, remote, tui.Options{
			NoAltScreen:  true,
			Input:        pr,
			Output:       &tuiOut,
			TickInterval: 25 * time.Millisecond,
		}); err != nil {
			tuiCancel()
			t.Fatalf("tui.RunServer(AttachMode): %v", err)
		}
		tuiCancel()
		if !strings.Contains(tuiOut.String(), "[q] detach") {
			t.Fatalf("attach TUI output missing [q] detach footer")
		}
		// srv1 must still be alive after TUI detach.
		if srv1.Status().ListenAddr == "" {
			t.Fatal("srv1 stopped unexpectedly after TUI detach")
		}

		// Stop srv1 -> Poll detects disconnect; then start srv2 on new port/token and verify auto-reattach.
		if err := srv1.Close(); err != nil {
			t.Fatalf("srv1.Close: %v", err)
		}
		closedSrv1 = true

		if err := remote.Sync(ctx); err == nil {
			t.Fatal("expected Poll error after srv1.Close")
		}
		if disc, _ := remote.Disconnected(); !disc {
			t.Fatal("expected Disconnected() == true after srv1.Close")
		}

		srv2, err := server.New(server.Config{
			ListenAddr: "127.0.0.1:0",
			PublicHost: "e2e-attach-2.example.test",
			PSK:        testPSK,
			AdminAddr:  "127.0.0.1:0",
			StateFile:  statePath,
			LogLevel:   "info",
			Logger:     logger,
		})
		if err != nil {
			t.Fatalf("srv2 server.New: %v", err)
		}
		if err := srv2.Start(); err != nil {
			t.Fatalf("srv2.Start: %v", err)
		}
		closedSrv2 := false
		defer func() {
			if !closedSrv2 {
				_ = srv2.Close()
			}
		}()

		srv2.LogStore().Logger("server").Info("e2e-attach-srv2-alive")
		if err := remote.Sync(ctx); err != nil {
			t.Fatalf("remote.Poll after srv2.Start: %v", err)
		}
		if disc, msg := remote.Disconnected(); disc {
			t.Fatalf("expected auto-reattach after srv2.Start, got Disconnected=(%v, %q)", disc, msg)
		}
		if got := remote.Snapshot(); got.PublicHost != "e2e-attach-2.example.test" || got.ListenAddr != srv2.Addr().String() {
			t.Fatalf("unexpected srv2 snapshot after auto-reattach: %+v", got)
		}
		foundSrv2Log := false
		for _, entry := range remote.LogStore().Entries() {
			if entry.Message == "e2e-attach-srv2-alive" {
				foundSrv2Log = true
				break
			}
		}
		if !foundSrv2Log {
			t.Fatalf("remote LogStore missing srv2 log after auto-reattach")
		}

		remote.Close()
		if err := srv2.Close(); err != nil {
			t.Fatalf("srv2.Close: %v", err)
		}
		closedSrv2 = true
	}

	runCycle()
	baseline := runtime.NumGoroutine()
	runCycle()
	assertNoGoroutineLeak(t, baseline)
}

func TestE2EServerNonLoopbackAdminPinnedHTTPSAttach(t *testing.T) {
	// Verify plaintext HTTP to non-loopback fails closed BEFORE dialing.
	if _, err := tui.NewRemoteServerBackend(adminapi.ClientConfig{
		AdminAddr: "192.0.2.10:9090",
		Token:     "e2e-non-loopback-secret",
	}); err == nil {
		t.Fatal("expected NewRemoteServerBackend to refuse plaintext non-loopback HTTP")
	}

	// Verify pinned HTTPS attach against a TLS-wrapped admin listener using AdminScheme="https" + CertPin.
	const tok = "e2e-https-admin-token"
	var pin string
	tlsSrv := httptest.NewTLSServer(adminapi.Middleware(adminapi.MiddlewareOptions{
		Token: tok,
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/status":
			adminapi.WriteJSON(w, http.StatusOK, server.ServerStatusSnapshot{
				Version:       version.Version,
				ListenAddr:    "127.0.0.1:3389",
				PublicHost:    "pinned-https.example.test",
				LogLevel:      "info",
				CertPin:       pin,
				LinkAvailable: true,
			})
		case "/api/v1/logs":
			adminapi.WriteJSON(w, http.StatusOK, []obs.LogEntry{})
		default:
			adminapi.WriteError(w, http.StatusNotFound, "not found")
		}
	})))
	defer tlsSrv.Close()
	pin = proto.CertPinFromDER(tlsSrv.Certificate().Raw).String()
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

	st, err := adminapi.ReadRuntimeState(statePath)
	if err != nil {
		t.Fatalf("ReadRuntimeState: %v", err)
	}
	remote, err := tui.NewRemoteServerBackend(adminapi.ClientConfig{
		AdminAddr:        st.AdminAddr,
		AdminScheme:      st.AdminScheme,
		CertPin:          st.CertPin,
		Token:            st.Token,
		StateFile:        statePath,
		AllowStateReload: true,
		Timeout:          2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewRemoteServerBackend: %v", err)
	}
	defer remote.Close()

	if err := remote.Sync(context.Background()); err != nil {
		t.Fatalf("remote.Sync over pinned HTTPS: %v", err)
	}
	if snap := remote.Snapshot(); snap.PublicHost != "pinned-https.example.test" || snap.CertPin != pin {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
}
