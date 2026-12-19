package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

func clientAdminRequest(t *testing.T, hc *http.Client, method, url, bearer, body string) (*http.Response, string) {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		t.Fatalf("NewRequest(%s %s): %v", method, url, err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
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

func TestE2EClientDaemonAdminAPIStreamingSpeedTestAndLeak(t *testing.T) {
	payload := make([]byte, 256*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	runCycle := func() {
		logger, _ := newLogger(t)
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/generate_204":
				w.WriteHeader(http.StatusNoContent)
			case "/__down":
				n, _ := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
				if n <= 0 {
					n = 65536
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
				for n > 0 {
					chunk := int64(len(payload))
					if n < chunk {
						chunk = n
					}
					_, _ = w.Write(payload[:chunk])
					n -= chunk
				}
			case "/slow-down":
				w.Header().Set("Content-Type", "application/octet-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("x"))
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
				<-r.Context().Done()
			case "/__up":
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusOK)
			default:
				fmt.Fprintf(w, "ok:%s", r.URL.Path)
			}
		}))
		defer origin.Close()

		srv, err := server.New(server.Config{
			ListenAddr:   "127.0.0.1:0",
			PSK:          testPSK,
			AllowPrivate: true,
			Logger:       logger,
		})
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("server.Start: %v", err)
		}
		defer srv.Close()

		pin, err := proto.ParseCertPin(srv.CertPin())
		if err != nil {
			t.Fatalf("ParseCertPin: %v", err)
		}
		statePath := filepath.Join(t.TempDir(), "state", adminapi.ClientStateFile)

		cl := client.New(client.Config{
			ServerAddr: srv.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			CertPins:   []proto.CertPin{pin},
			AdminAddr:  "127.0.0.1:0",
			StateFile:  statePath,
			LogLevel:   "info",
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
		if strings.Contains(string(rawState), string(testPSK)) {
			t.Fatalf("state file leaked PSK: %s", string(rawState))
		}
		st, err := adminapi.ReadRuntimeState(statePath)
		if err != nil {
			t.Fatalf("ReadRuntimeState: %v", err)
		}
		if st.PID != os.Getpid() || st.AdminAddr != cl.AdminAddr().String() || st.SOCKSAddr != cl.Addr().String() || len(st.Token) != 64 {
			t.Fatalf("unexpected RuntimeState: %+v", st)
		}

		// 1. Verify SOCKS5 proxy serves traffic cleanly.
		if got := socksHTTPGet(t, st.SOCKSAddr, origin.Listener.Addr().String(), "/daemon-ok"); got != "ok:/daemon-ok" {
			t.Fatalf("socksHTTPGet = %q, want ok:/daemon-ok", got)
		}

		hc := testutil.AdminTLSClient(t, statePath)
		base := "https://" + st.AdminAddr

		// 2. Verify unauthenticated request is rejected on client Admin API.
		unauthResp, _ := clientAdminRequest(t, hc, http.MethodGet, base+"/api/v1/status", "", "")
		if unauthResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET /api/v1/status = %d, want 401", unauthResp.StatusCode)
		}

		// 3. Verify GET /api/v1/status reports connected state, version, and zero secrets.
		rStatus, bodyStatus := clientAdminRequest(t, hc, http.MethodGet, base+"/api/v1/status", st.Token, "")
		if rStatus.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/status = %d, body=%s", rStatus.StatusCode, bodyStatus)
		}
		if strings.Contains(bodyStatus, string(testPSK)) || strings.Contains(bodyStatus, st.Token) {
			t.Fatalf("status leaked secret: %s", bodyStatus)
		}
		var snap client.ClientStatusSnapshot
		if err := json.Unmarshal([]byte(bodyStatus), &snap); err != nil {
			t.Fatalf("unmarshal status: %v", err)
		}
		if snap.State != client.StateConnected || snap.Version != version.Version || snap.LogLevel != "info" {
			t.Fatalf("unexpected client status snapshot: %+v", snap)
		}

		// 4. Verify POST /api/v1/log-level and GET /api/v1/logs?since_seq=... with redaction.
		rLvl, lvlBody := clientAdminRequest(t, hc, http.MethodPost, base+"/api/v1/log-level", st.Token, `{"level":"debug"}`)
		if rLvl.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/v1/log-level = %d", rLvl.StatusCode)
		}
		var lvlOut struct {
			OK       bool   `json:"ok"`
			Level    string `json:"level"`
			LogLevel string `json:"log_level"`
		}
		if err := json.Unmarshal([]byte(lvlBody), &lvlOut); err != nil || !lvlOut.OK || lvlOut.Level != "debug" || lvlOut.LogLevel != "debug" {
			t.Fatalf("unexpected POST /api/v1/log-level response: %q err=%v", lvlBody, err)
		}
		cl.LogStore().Logger("client").Info("e2e-daemon-log-1", "token", st.Token)
		cl.LogStore().Logger("client").Debug("e2e-daemon-log-2", "psk", string(testPSK))

		_, allLogsBody := clientAdminRequest(t, hc, http.MethodGet, base+"/api/v1/logs", st.Token, "")
		if strings.Contains(allLogsBody, string(testPSK)) || strings.Contains(allLogsBody, st.Token) {
			t.Fatalf("logs leaked secret: %s", allLogsBody)
		}
		var entries []obs.LogEntry
		if err := json.Unmarshal([]byte(allLogsBody), &entries); err != nil {
			t.Fatal(err)
		}
		var seq1 uint64
		for _, e := range entries {
			if e.Message == "e2e-daemon-log-1" {
				seq1 = e.Seq
				break
			}
		}
		if seq1 == 0 {
			t.Fatalf("e2e-daemon-log-1 not found in %+v", entries)
		}
		rNext, nextBody := clientAdminRequest(t, hc, http.MethodGet, base+"/api/v1/logs?since_seq="+strconv.FormatUint(seq1, 10)+"&level=debug&limit=1", st.Token, "")
		if rNext.StatusCode != http.StatusOK {
			t.Fatalf("GET since_seq = %d", rNext.StatusCode)
		}
		var nextEntries []obs.LogEntry
		if err := json.Unmarshal([]byte(nextBody), &nextEntries); err != nil {
			t.Fatal(err)
		}
		if len(nextEntries) != 1 || nextEntries[0].Message != "e2e-daemon-log-2" {
			t.Fatalf("expected [e2e-daemon-log-2], got %+v", nextEntries)
		}

		// 5. Verify POST /api/v1/preflight passes all 5 stages against origin.
		preBodyReq, _ := json.Marshal(client.PreflightOptions{
			Target:  origin.Listener.Addr().String(),
			Timeout: 3 * time.Second,
		})
		rPre, preBody := clientAdminRequest(t, hc, http.MethodPost, base+"/api/v1/preflight", st.Token, string(preBodyReq))
		if rPre.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/v1/preflight = %d: %s", rPre.StatusCode, preBody)
		}
		var preRep client.PreflightReport
		if err := json.Unmarshal([]byte(preBody), &preRep); err != nil {
			t.Fatalf("unmarshal preflight: %v", err)
		}
		if !preRep.Passed() || len(preRep.Stages) != 5 || preRep.Stages[4].Status != client.PreflightPass {
			t.Fatalf("unexpected E2E preflight report: %s", preRep.Format())
		}

		// 6. Verify POST /api/v1/speedtest streams 4 progress events + 1 passing report event.
		stReqBytes, _ := json.Marshal(client.SpeedTestOptions{
			LatencyURL:       origin.URL + "/generate_204",
			DownloadURL:      origin.URL + "/__down?bytes={bytes}",
			UploadURL:        origin.URL + "/__up",
			DownloadBytes:    64 * 1024,
			MultiStreams:     2,
			MultiStreamBytes: 32 * 1024,
			UploadBytes:      32 * 1024,
			LatencyProbes:    2,
			Timeout:          15 * time.Second,
		})
		hcStream := testutil.AdminTLSClient(t, statePath)
		hcStream.Timeout = 0
		defer hcStream.CloseIdleConnections()

		reqStream, _ := http.NewRequest(http.MethodPost, base+"/api/v1/speedtest", strings.NewReader(string(stReqBytes)))
		reqStream.Header.Set("Authorization", "Bearer "+st.Token)
		reqStream.Header.Set("Content-Type", "application/json")
		respStream, err := hcStream.Do(reqStream)
		if err != nil {
			t.Fatalf("POST /api/v1/speedtest: %v", err)
		}
		var phases []int
		var finalReport *client.SpeedTestReport
		scanner := bufio.NewScanner(respStream.Body)
		for scanner.Scan() {
			var ev client.SpeedTestStreamEvent
			if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
				_ = respStream.Body.Close()
				t.Fatalf("decode NDJSON event %q: %v", scanner.Text(), err)
			}
			switch ev.Type {
			case "progress":
				if ev.Progress == nil {
					_ = respStream.Body.Close()
					t.Fatal("progress event missing Progress payload")
				}
				phases = append(phases, ev.Progress.Phase)
			case "report":
				finalReport = ev.Report
			default:
				_ = respStream.Body.Close()
				t.Fatalf("unexpected NDJSON event type %q", ev.Type)
			}
		}
		if err := scanner.Err(); err != nil {
			_ = respStream.Body.Close()
			t.Fatalf("stream scanner error: %v", err)
		}
		_ = respStream.Body.Close()
		if len(phases) != 4 || phases[0] != 1 || phases[1] != 2 || phases[2] != 3 || phases[3] != 4 {
			t.Fatalf("speedtest NDJSON phases = %v, want [1 2 3 4]", phases)
		}
		if finalReport == nil || !finalReport.Passed() {
			t.Fatalf("expected passing speedtest report, got %+v", finalReport)
		}

		// 7. Verify mid-stream speedtest cancellation + 409 Conflict serialization.
		slowOpts, _ := json.Marshal(client.SpeedTestOptions{
			LatencyURL:       origin.URL + "/generate_204",
			DownloadURL:      origin.URL + "/slow-down",
			UploadURL:        origin.URL + "/__up",
			DownloadBytes:    64 * 1024,
			MultiStreams:     2,
			MultiStreamBytes: 32 * 1024,
			LatencyProbes:    1,
			SkipUpload:       true,
			Timeout:          15 * time.Second,
		})
		cancelCtx, cancelSlow := context.WithCancel(context.Background())
		reqSlow, _ := http.NewRequestWithContext(cancelCtx, http.MethodPost, base+"/api/v1/speedtest", strings.NewReader(string(slowOpts)))
		reqSlow.Header.Set("Authorization", "Bearer "+st.Token)
		reqSlow.Header.Set("Content-Type", "application/json")
		respSlow, err := hcStream.Do(reqSlow)
		if err != nil {
			cancelSlow()
			t.Fatalf("POST slow speedtest: %v", err)
		}
		slowScan := bufio.NewScanner(respSlow.Body)
		sawPhase2 := false
		for slowScan.Scan() {
			var ev client.SpeedTestStreamEvent
			if err := json.Unmarshal(slowScan.Bytes(), &ev); err != nil {
				cancelSlow()
				_ = respSlow.Body.Close()
				t.Fatal(err)
			}
			if ev.Type == "progress" && ev.Progress != nil && ev.Progress.Phase == 2 {
				sawPhase2 = true
				break
			}
		}
		if !sawPhase2 {
			cancelSlow()
			_ = respSlow.Body.Close()
			t.Fatalf("did not reach phase 2 before stream ended (err=%v)", slowScan.Err())
		}

		// Concurrent preflight must return 409 Conflict while slow speedtest is in flight.
		rBusy, _ := clientAdminRequest(t, hc, http.MethodPost, base+"/api/v1/preflight", st.Token, "{}")
		if rBusy.StatusCode != http.StatusConflict {
			cancelSlow()
			_ = respSlow.Body.Close()
			t.Fatalf("concurrent preflight while speedtest running = %d, want 409", rBusy.StatusCode)
		}

		// Cancel client request and wait for lock release.
		cancelSlow()
		_ = respSlow.Body.Close()
		lockDeadline := time.Now().Add(3 * time.Second)
		for {
			rAfter, _ := clientAdminRequest(t, hc, http.MethodPost, base+"/api/v1/preflight", st.Token, "{}")
			if rAfter.StatusCode == http.StatusOK {
				break
			}
			if rAfter.StatusCode != http.StatusConflict {
				t.Fatalf("post-cancel preflight = %d, want 200/409", rAfter.StatusCode)
			}
			if time.Now().After(lockDeadline) {
				t.Fatal("timed out waiting for canceled speedtest lock release")
			}
			time.Sleep(25 * time.Millisecond)
		}

		// 8. Verify POST /api/v1/diag-export returns redacted DiagnosticBundle JSON.
		rDiag, diagBody := clientAdminRequest(t, hc, http.MethodPost, base+"/api/v1/diag-export", st.Token, `{"privacy":false}`)
		if rDiag.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/v1/diag-export = %d", rDiag.StatusCode)
		}
		if strings.Contains(diagBody, string(testPSK)) || strings.Contains(diagBody, st.Token) {
			t.Fatalf("diag-export leaked secret: %s", diagBody)
		}
		var bundle client.DiagnosticBundle
		if err := json.Unmarshal([]byte(diagBody), &bundle); err != nil {
			t.Fatalf("unmarshal diag bundle: %v", err)
		}
		if !bundle.Config.PSKConfigured || len(bundle.Logs) == 0 {
			t.Fatalf("unexpected diag bundle: %+v", bundle.Config)
		}

		// 9. Verify POST /api/v1/reconnect succeeds and SOCKS5 still works.
		rReconn, _ := clientAdminRequest(t, hc, http.MethodPost, base+"/api/v1/reconnect", st.Token, "{}")
		if rReconn.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/v1/reconnect = %d", rReconn.StatusCode)
		}
		if got := socksHTTPGet(t, st.SOCKSAddr, origin.Listener.Addr().String(), "/after-reconnect"); got != "ok:/after-reconnect" {
			t.Fatalf("post-reconnect socksHTTPGet = %q, want ok:/after-reconnect", got)
		}

		// 10. Verify POST /api/v1/shutdown shuts down cleanly and removes state file.
		rShut, _ := clientAdminRequest(t, hc, http.MethodPost, base+"/api/v1/shutdown", st.Token, "{}")
		if rShut.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/v1/shutdown = %d", rShut.StatusCode)
		}
		select {
		case <-cl.Done():
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for cl.Done() after POST /api/v1/shutdown")
		}
		if err := cl.Close(); err != nil {
			t.Fatalf("cl.Close: %v", err)
		}
		closedCli = true
		if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("statePath still exists after shutdown: %v", err)
		}
	}

	// Warm up one-time runtime/HTTP pools before capturing goroutine baseline.
	runCycle()
	baseline := runtime.NumGoroutine()

	runCycle()
	assertNoGoroutineLeak(t, baseline)
}

type syncOutputBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncOutputBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncOutputBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitForOutputContains(t *testing.T, buf *syncOutputBuffer, substr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if strings.Contains(buf.String(), substr) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for TUI output containing %q\nlast output:\n%s", substr, buf.String())
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestE2EClientDaemonAttachDetachReattachShutdownAndLeak(t *testing.T) {
	runCycle := func() {
		logger, _ := newLogger(t)
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "ok:%s", r.URL.Path)
		}))
		defer origin.Close()

		srv, err := server.New(server.Config{
			ListenAddr:   "127.0.0.1:0",
			PSK:          testPSK,
			AllowPrivate: true,
			Logger:       logger,
		})
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("server.Start: %v", err)
		}
		defer srv.Close()

		pin, err := proto.ParseCertPin(srv.CertPin())
		if err != nil {
			t.Fatalf("ParseCertPin: %v", err)
		}
		statePath := filepath.Join(t.TempDir(), "state", adminapi.ClientStateFile)

		cl1 := client.New(client.Config{
			ServerAddr: srv.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			CertPins:   []proto.CertPin{pin},
			AdminAddr:  "127.0.0.1:0",
			StateFile:  statePath,
			LogLevel:   "info",
			Logger:     logger,
		})
		if err := cl1.Start(); err != nil {
			t.Fatalf("cl1.Start: %v", err)
		}
		closed1 := false
		defer func() {
			if !closed1 {
				_ = cl1.Close()
			}
		}()

		// Phase A: Attach via runtime state file, observe live telemetry + logs, export diag, and detach with 'q'.
		rc1, err := tui.NewRemoteClient(adminapi.ClientConfig{StateFile: statePath})
		if err != nil {
			t.Fatalf("NewRemoteClient #1: %v", err)
		}
		defer rc1.Close()
		cl1.LogStore().Logger("client").Info("attach-e2e-log-1")
		if err := rc1.Sync(context.Background()); err != nil {
			t.Fatalf("rc1.Sync: %v", err)
		}

		diagPath := filepath.Join(t.TempDir(), "attach-diag.json")
		if _, err := rc1.ExportDiagnosticBundle(diagPath, client.DiagnosticBundleOptions{}); err != nil {
			t.Fatalf("ExportDiagnosticBundle: %v", err)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(diagPath)
			if err != nil {
				t.Fatalf("Stat diagPath: %v", err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("diagPath mode = %#o, want 0600", info.Mode().Perm())
			}
		}
		if rawDiag, err := os.ReadFile(diagPath); err != nil || strings.Contains(string(rawDiag), string(testPSK)) {
			t.Fatalf("diag export read err=%v or leaked PSK", err)
		}

		inR1, inW1 := io.Pipe()
		out1 := &syncOutputBuffer{}
		tuiDone1 := make(chan error, 1)
		ctx1, cancel1 := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel1()
		go func() {
			tuiDone1 <- tui.Run(ctx1, rc1, tui.Options{
				NoAltScreen:  true,
				Input:        inR1,
				Output:       out1,
				TickInterval: 30 * time.Millisecond,
			})
		}()

		waitForOutputContains(t, out1, "[q] detach", 5*time.Second)
		waitForOutputContains(t, out1, "attach-e2e-log-1", 5*time.Second)
		_, _ = io.WriteString(inW1, "q")
		_ = inW1.Close()
		if err := <-tuiDone1; err != nil {
			t.Fatalf("tui.Run #1 failed: %v", err)
		}
		_ = inR1.Close()
		rc1.Close()

		// SOCKS5 proxy and daemon state file must remain live after detach.
		if got := socksHTTPGet(t, cl1.Addr().String(), origin.Listener.Addr().String(), "/after-detach"); got != "ok:/after-detach" {
			t.Fatalf("post-detach socksHTTPGet = %q, want ok:/after-detach", got)
		}
		if _, err := os.Stat(statePath); err != nil {
			t.Fatalf("statePath missing after detach: %v", err)
		}

		// Phase B: Reattach, stop cl1 -> see DAEMON DISCONNECTED -> start cl2 -> auto-reattach -> Shift+Q + y shutdown.
		rc2, err := tui.NewRemoteClient(adminapi.ClientConfig{StateFile: statePath})
		if err != nil {
			t.Fatalf("NewRemoteClient #2: %v", err)
		}
		defer rc2.Close()
		if err := rc2.Sync(context.Background()); err != nil {
			t.Fatalf("rc2.Sync: %v", err)
		}

		inR2, inW2 := io.Pipe()
		out2 := &syncOutputBuffer{}
		tuiDone2 := make(chan error, 1)
		ctx2, cancel2 := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel2()
		go func() {
			tuiDone2 <- tui.Run(ctx2, rc2, tui.Options{
				NoAltScreen:  true,
				Input:        inR2,
				Output:       out2,
				TickInterval: 30 * time.Millisecond,
			})
		}()

		waitForOutputContains(t, out2, "CONNECTED (TCP)", 5*time.Second)

		// Stop cl1 and observe DAEMON DISCONNECTED (retrying...) banner.
		if err := cl1.Close(); err != nil {
			t.Fatalf("cl1.Close: %v", err)
		}
		closed1 = true
		waitForOutputContains(t, out2, "DAEMON DISCONNECTED (retrying...)", 5*time.Second)

		// Start cl2 on the same statePath with a brand-new ephemeral admin port & token.
		cl2 := client.New(client.Config{
			ServerAddr: srv.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			CertPins:   []proto.CertPin{pin},
			AdminAddr:  "127.0.0.1:0",
			StateFile:  statePath,
			LogLevel:   "info",
			Logger:     logger,
		})
		if err := cl2.Start(); err != nil {
			t.Fatalf("cl2.Start: %v", err)
		}
		closed2 := false
		defer func() {
			if !closed2 {
				_ = cl2.Close()
			}
		}()
		cl2.LogStore().Logger("client").Info("attach-e2e-daemon2-reattached")

		waitForOutputContains(t, out2, "attach-e2e-daemon2-reattached", 5*time.Second)

		// Confirmed Shift+Q -> y shuts down cl2 cleanly and exits the TUI.
		_, _ = io.WriteString(inW2, "Q")
		waitForOutputContains(t, out2, "Stop background daemon? [y/N]", 5*time.Second)
		_, _ = io.WriteString(inW2, "y")
		_ = inW2.Close()
		if err := <-tuiDone2; err != nil {
			t.Fatalf("tui.Run #2 failed: %v", err)
		}
		_ = inR2.Close()
		rc2.Close()

		select {
		case <-cl2.Done():
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for cl2.Done() after confirmed Shift+Q shutdown")
		}
		if err := cl2.Close(); err != nil {
			t.Fatalf("cl2.Close: %v", err)
		}
		closed2 = true
		if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("statePath still exists after confirmed shutdown: %v", err)
		}
	}

	runCycle()
	baseline := runtime.NumGoroutine()

	runCycle()
	assertNoGoroutineLeak(t, baseline)
}

func TestE2EClientAttachAdapterAdminAPIContract(t *testing.T) {
	logger, _ := newLogger(t)
	srv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		AllowPrivate: true,
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	defer srv.Close()

	pin, err := proto.ParseCertPin(srv.CertPin())
	if err != nil {
		t.Fatalf("ParseCertPin: %v", err)
	}
	statePath := filepath.Join(t.TempDir(), "state", adminapi.ClientStateFile)
	cl := client.New(client.Config{
		ServerAddr: srv.Addr().String(),
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        testPSK,
		CertPins:   []proto.CertPin{pin},
		AdminAddr:  "127.0.0.1:0",
		StateFile:  statePath,
		LogLevel:   "info",
		Logger:     logger,
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("cl.Start: %v", err)
	}
	defer func() { _ = cl.Close() }()

	fastOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latency":
			w.WriteHeader(http.StatusNoContent)
		case "/download":
			w.Header().Set("Content-Type", "application/octet-stream")
			n, err := strconv.Atoi(r.URL.Query().Get("bytes"))
			if err != nil || n < 1 || n > 64*1024 {
				http.Error(w, "invalid requested size", http.StatusBadRequest)
				return
			}
			_, _ = w.Write(bytes.Repeat([]byte("S"), n))
		default:
			_, _ = fmt.Fprintf(w, "ok:%s", r.URL.Path)
		}
	}))
	defer fastOrigin.Close()

	rc, err := tui.NewRemoteClient(adminapi.ClientConfig{StateFile: statePath})
	if err != nil {
		t.Fatalf("NewRemoteClient: %v", err)
	}
	defer rc.Close()

	var adapter tui.Client = rc
	ctx := context.Background()
	if err := rc.Sync(ctx); err != nil {
		t.Fatalf("initial Sync: %v", err)
	}

	// 1. Reconnect triggers POST /api/v1/reconnect on the real daemon and leaves SOCKS5 healthy.
	if err := adapter.Reconnect(); err != nil {
		t.Fatalf("adapter.Reconnect: %v", err)
	}
	if got := socksHTTPGet(t, cl.Addr().String(), fastOrigin.Listener.Addr().String(), "/after-reconnect"); got != "ok:/after-reconnect" {
		t.Fatalf("post-reconnect socksHTTPGet = %q, want ok:/after-reconnect", got)
	}

	// 2. SetLogLevel updates the real daemon level and surfaces the normalized daemon response.
	if err := adapter.SetLogLevel("DEBUG"); err != nil {
		t.Fatalf("adapter.SetLogLevel(DEBUG): %v", err)
	}
	if got := adapter.Snapshot().LogLevel; got != "debug" {
		t.Fatalf("adapter.Snapshot().LogLevel = %q, want debug", got)
	}
	if got := adapter.LogStore().Level(); got != slog.LevelDebug {
		t.Fatalf("adapter.LogStore().Level() = %v, want debug", got)
	}
	if got := cl.LogStore().Level(); got != slog.LevelDebug {
		t.Fatalf("cl.LogStore().Level() = %v, want debug", got)
	}
	if err := adapter.SetLogLevel("INFO"); err != nil {
		t.Fatalf("adapter.SetLogLevel(INFO): %v", err)
	}
	if got := cl.LogStore().Level(); got != slog.LevelInfo {
		t.Fatalf("cl.LogStore().Level() = %v, want info", got)
	}

	// 3. RunPreflight drives POST /api/v1/preflight end to end.
	pf := adapter.RunPreflight(ctx, client.PreflightOptions{})
	if !pf.Passed() || len(pf.Stages) < 4 {
		t.Fatalf("adapter.RunPreflight failed: %+v", pf)
	}

	// 4. RunSpeedTest streams NDJSON progress + final report from the real daemon.
	fastOpts := client.SpeedTestOptions{
		LatencyURL:    fastOrigin.URL + "/latency",
		DownloadURL:   fastOrigin.URL + "/download?bytes={bytes}",
		DownloadBytes: 64 * 1024,
		MultiStreams:  2,
		SkipUpload:    true,
	}
	var progressPhases []int
	stRep := adapter.RunSpeedTest(ctx, fastOpts, func(p client.SpeedTestProgress) {
		progressPhases = append(progressPhases, p.Phase)
	})
	if !stRep.Passed() || len(progressPhases) == 0 || stRep.SingleDownload.Bytes != 64*1024 ||
		stRep.MultiDownload.Bytes != stRep.SingleDownload.Bytes || stRep.MultiDownload.HTTPConnections != 2 ||
		stRep.SingleDownload.TunnelSessions != 1 || stRep.MultiDownload.TunnelSessions < 1 {
		t.Fatalf("adapter.RunSpeedTest failed: rep=%+v phases=%v", stRep, progressPhases)
	}

	// 5. While a speedtest is in flight: concurrent RunPreflight / RunSpeedTest get 409 Conflict,
	//    and cancelling the caller context cancels the daemon speedtest and origin request.
	downloadStarted := make(chan struct{})
	var startOnce sync.Once
	originCancelled := make(chan struct{})
	var cancelOnce sync.Once
	var blockingHits atomic.Int32
	blockingOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latency":
			w.WriteHeader(http.StatusNoContent)
		case "/download":
			hit := blockingHits.Add(1)
			startOnce.Do(func() { close(downloadStarted) })
			<-r.Context().Done()
			if hit == 1 {
				cancelOnce.Do(func() { close(originCancelled) })
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer blockingOrigin.Close()

	cancelCtx, cancelSpeed := context.WithCancel(ctx)
	defer cancelSpeed()
	blockingDone := make(chan client.SpeedTestReport, 1)
	go func() {
		blockingDone <- adapter.RunSpeedTest(cancelCtx, client.SpeedTestOptions{
			LatencyURL:    blockingOrigin.URL + "/latency",
			DownloadURL:   blockingOrigin.URL + "/download",
			DownloadBytes: 1024 * 1024,
			MultiStreams:  2,
			SkipUpload:    true,
		}, nil)
	}()

	select {
	case <-downloadStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for active speedtest to start on daemon")
	}

	pfConflict := adapter.RunPreflight(ctx, client.PreflightOptions{})
	if pfConflict.Passed() || !pfConflict.Conflict {
		t.Fatalf("expected RunPreflight 409 Conflict during active speedtest, got %+v", pfConflict)
	}
	stConflict := adapter.RunSpeedTest(ctx, fastOpts, nil)
	if stConflict.Passed() || !stConflict.Conflict {
		t.Fatalf("expected RunSpeedTest 409 Conflict during active speedtest, got %+v", stConflict)
	}

	cancelSpeed()
	select {
	case <-originCancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not propagate speedtest HTTP request cancellation to origin")
	}
	select {
	case rep := <-blockingDone:
		if !rep.Cancelled {
			t.Fatalf("expected Cancelled=true after cancelSpeed(), got %+v", rep)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for cancelled RunSpeedTest to return")
	}
}
