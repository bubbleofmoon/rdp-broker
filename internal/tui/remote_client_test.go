package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

func TestRemoteClientStatusAndCursorLogPollingNoDuplicates(t *testing.T) {
	t.Parallel()

	const wantToken = "test-remote-token-123"
	var mu sync.Mutex
	snap := client.ClientStatusSnapshot{
		Version:    "v1.2.3",
		LogLevel:   "info",
		State:      client.StateConnected,
		ServerAddr: "198.51.100.10:3389",
		SOCKSAddr:  "127.0.0.1:1080",
		BytesTX:    1024,
		BytesRX:    2048,
	}
	logs := []obs.LogEntry{
		{Seq: 1, Time: time.Now().UTC(), Level: "INFO", Component: "client", Message: "first"},
		{Seq: 2, Time: time.Now().UTC(), Level: "INFO", Component: "client", Message: "second"},
	}
	var seenSince []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			mu.Lock()
			cur := snap
			mu.Unlock()
			adminapi.WriteJSON(w, http.StatusOK, cur)
		case "/api/v1/logs":
			since := r.URL.Query().Get("since_seq")
			mu.Lock()
			seenSince = append(seenSince, since)
			var out []obs.LogEntry
			// Intentionally return a duplicate Seq=2 on the second poll when since_seq=2
			// if configured, to prove RemoteClient deduplicates by Seq.
			for _, e := range logs {
				if since == "" || since == "0" || e.Seq >= 2 {
					out = append(out, e)
				}
			}
			mu.Unlock()
			adminapi.WriteJSON(w, http.StatusOK, out)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	rc, err := NewRemoteClient(adminapi.ClientConfig{
		AdminAddr: addr,
		Token:     wantToken,
		LogLimit:  100,
	})
	if err != nil {
		t.Fatalf("NewRemoteClient: %v", err)
	}
	defer rc.Close()

	if err := rc.Sync(context.Background()); err != nil {
		t.Fatalf("initial Sync: %v", err)
	}
	if rc.Disconnected() {
		t.Fatal("DaemonDisconnected = true after successful Sync")
	}
	gotSnap := rc.Snapshot()
	if gotSnap.State != client.StateConnected || gotSnap.BytesTX != 1024 {
		t.Fatalf("unexpected Snapshot: %+v", gotSnap)
	}
	if got := rc.LogStore().Entries(); len(got) != 2 || got[0].Seq != 1 || got[1].Seq != 2 {
		t.Fatalf("unexpected initial logs: %+v", got)
	}

	// Second tick: server adds seq=3 and updates log_level=debug, but also replays seq=2.
	mu.Lock()
	snap.LogLevel = "debug"
	snap.BytesTX = 4096
	logs = append(logs, obs.LogEntry{Seq: 3, Time: time.Now().UTC(), Level: "DEBUG", Component: "client", Message: "third"})
	mu.Unlock()

	if err := rc.Sync(context.Background()); err != nil {
		t.Fatalf("second Sync: %v", err)
	}
	if got := rc.Snapshot(); got.BytesTX != 4096 || got.LogLevel != "debug" {
		t.Fatalf("updated Snapshot mismatch: %+v", got)
	}
	if gotLvl := strings.ToLower(rc.LogStore().Level().String()); gotLvl != "debug" {
		t.Fatalf("local LogStore level = %q, want debug", gotLvl)
	}
	gotLogs := rc.LogStore().Entries()
	if len(gotLogs) != 3 || gotLogs[0].Seq != 1 || gotLogs[1].Seq != 2 || gotLogs[2].Seq != 3 {
		t.Fatalf("expected 3 deduplicated logs [1 2 3], got %+v", gotLogs)
	}
	mu.Lock()
	if len(seenSince) < 2 || seenSince[1] != "2" {
		t.Fatalf("expected second poll since_seq=2, got %v", seenSince)
	}
	mu.Unlock()
}

func TestRemoteClientSetLogLevelRequiresResponseKeyAndExplicitAddrNoRestart(t *testing.T) {
	t.Parallel()

	const tok = "controls-token"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			adminapi.WriteJSON(w, http.StatusOK, client.ClientStatusSnapshot{
				State:      client.StateConnected,
				ServerAddr: "203.0.113.20:3389",
				LogLevel:   "info",
			})
		case "/api/v1/logs":
			adminapi.WriteJSON(w, http.StatusOK, []obs.LogEntry{})
		case "/api/v1/log-level":
			adminapi.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rc, err := NewRemoteClient(adminapi.ClientConfig{
		AdminAddr: strings.TrimPrefix(srv.URL, "http://"),
		Token:     tok,
	})
	if err != nil {
		t.Fatalf("NewRemoteClient: %v", err)
	}
	defer rc.Close()

	if err := rc.Sync(context.Background()); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if err := rc.SetLogLevel("debug"); err == nil {
		t.Fatal("expected SetLogLevel to fail when daemon response omits level/log_level keys")
	}
	if got := rc.LogStore().Level().String(); strings.ToLower(got) != "info" {
		t.Fatalf("LogStore level changed despite missing response key: got %q, want info", got)
	}
	if rc.CanRestartDaemon() {
		t.Fatal("expected CanRestartDaemon() = false when attached via explicit AdminAddr without state ExecID")
	}
}

func TestRemoteClientDisconnectAndStateFileAutoReattach(t *testing.T) {
	t.Parallel()

	const tok1 = "boot-token-1"
	const tok2 = "boot-token-2"

	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			adminapi.WriteJSON(w, http.StatusOK, client.ClientStatusSnapshot{
				State:      client.StateConnected,
				ServerAddr: "srv1:3389",
			})
		case "/api/v1/logs":
			adminapi.WriteJSON(w, http.StatusOK, []obs.LogEntry{
				{Seq: 1, Time: time.Now().UTC(), Level: "INFO", Message: "from-daemon-1"},
			})
		}
	}))
	defer srv1.Close()

	statePath := filepath.Join(t.TempDir(), adminapi.ClientStateFile)
	lease1, err := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: strings.TrimPrefix(srv1.URL, "http://"),
		Token:     tok1,
		StartedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #1: %v", err)
	}
	defer func() { _ = lease1.Release() }()

	rc, err := NewRemoteClient(adminapi.ClientConfig{StateFile: statePath})
	if err != nil {
		t.Fatalf("NewRemoteClient: %v", err)
	}
	defer rc.Close()

	if err := rc.Sync(context.Background()); err != nil {
		t.Fatalf("initial Sync: %v", err)
	}
	if rc.Disconnected() || rc.Snapshot().ServerAddr != "srv1:3389" {
		t.Fatalf("expected connected to srv1, got disconnected=%v snap=%+v", rc.Disconnected(), rc.Snapshot())
	}

	// Daemon #1 stops and releases state lease.
	srv1.Close()
	_ = lease1.Release()

	if err := rc.Sync(context.Background()); err == nil {
		t.Fatal("expected Sync error after daemon #1 stopped")
	}
	if !rc.Disconnected() {
		t.Fatal("expected DaemonDisconnected() = true after daemon #1 stopped")
	}

	// Daemon #2 starts on a brand-new ephemeral port and per-boot token.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok2 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			adminapi.WriteJSON(w, http.StatusOK, client.ClientStatusSnapshot{
				State:      client.StateConnected,
				ServerAddr: "srv2:3389",
			})
		case "/api/v1/logs":
			since := r.URL.Query().Get("since_seq")
			if since != "" && since != "0" {
				adminapi.WriteJSON(w, http.StatusOK, []obs.LogEntry{})
				return
			}
			adminapi.WriteJSON(w, http.StatusOK, []obs.LogEntry{
				{Seq: 1, Time: time.Now().UTC(), Level: "INFO", Message: fmt.Sprintf("from-daemon-2-since-%s", since)},
			})
		}
	}))
	defer srv2.Close()

	lease2, err := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: strings.TrimPrefix(srv2.URL, "http://"),
		Token:     tok2,
		ExecID:    adminapi.CurrentExecID(),
		StartedAt: time.Now().UTC().Add(time.Second),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #2: %v", err)
	}
	defer func() { _ = lease2.Release() }()

	if err := rc.Sync(context.Background()); err != nil {
		t.Fatalf("auto-reattach Sync failed: %v", err)
	}
	if !rc.CanRestartDaemon() {
		t.Fatal("expected CanRestartDaemon() = true when RuntimeState.ExecID matches CurrentExecID()")
	}
	if rc.Disconnected() {
		t.Fatal("expected DaemonDisconnected() = false after auto-reattach")
	}
	if rc.Snapshot().ServerAddr != "srv2:3389" {
		t.Fatalf("expected Snapshot from srv2, got %+v", rc.Snapshot())
	}
	entries := rc.LogStore().Entries()
	if len(entries) < 2 || !strings.Contains(entries[len(entries)-1].Message, "from-daemon-2") {
		t.Fatalf("expected logs from restarted daemon #2, got %+v", entries)
	}
}

func TestRemoteClientSharesSuppliedRedactorAndExplicitAllowStateReload(t *testing.T) {
	t.Parallel()

	const tok1 = "shared-redactor-tok-1"
	const tok2 = "shared-redactor-tok-2"
	const extraSecret = "caller-registered-secret-xyz"

	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			adminapi.WriteJSON(w, http.StatusOK, client.ClientStatusSnapshot{State: client.StateConnected, ServerAddr: "s1:3389"})
		case "/api/v1/logs":
			adminapi.WriteJSON(w, http.StatusOK, []obs.LogEntry{
				{Seq: 1, Time: time.Now().UTC(), Level: "INFO", Message: "contains " + extraSecret + " and " + tok1},
			})
		}
	}))
	defer srv1.Close()

	statePath := filepath.Join(t.TempDir(), adminapi.ClientStateFile)
	lease1, err := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: strings.TrimPrefix(srv1.URL, "http://"),
		Token:     tok1,
		StartedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #1: %v", err)
	}
	defer func() { _ = lease1.Release() }()

	callerRedactor := &obs.Redactor{}
	callerRedactor.RegisterSecretString(extraSecret)

	rc, err := NewRemoteClient(adminapi.ClientConfig{
		AdminAddr:        strings.TrimPrefix(srv1.URL, "http://"),
		Token:            tok1,
		StateFile:        statePath,
		AllowStateReload: true,
		Redactor:         callerRedactor,
	})
	if err != nil {
		t.Fatalf("NewRemoteClient: %v", err)
	}
	defer rc.Close()

	if rc.LogStore().Redactor() != callerRedactor {
		t.Fatal("expected RemoteClient LogStore to share caller-supplied Redactor")
	}
	if err := rc.Sync(context.Background()); err != nil {
		t.Fatalf("initial Sync: %v", err)
	}
	entries := rc.LogStore().Entries()
	if len(entries) != 1 || strings.Contains(entries[0].FormatPlain(), extraSecret) || strings.Contains(entries[0].FormatPlain(), tok1) {
		t.Fatalf("ingested log leaked secret: %+v", entries)
	}

	// Daemon restarts on a new port/token; explicit AdminAddr + AllowStateReload=true must reload and reattach.
	srv1.Close()
	_ = lease1.Release()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok2 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			adminapi.WriteJSON(w, http.StatusOK, client.ClientStatusSnapshot{State: client.StateConnected, ServerAddr: "s2:3389"})
		case "/api/v1/logs":
			adminapi.WriteJSON(w, http.StatusOK, []obs.LogEntry{})
		}
	}))
	defer srv2.Close()

	lease2, err := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: strings.TrimPrefix(srv2.URL, "http://"),
		Token:     tok2,
		StartedAt: time.Now().UTC().Add(time.Second),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #2: %v", err)
	}
	defer func() { _ = lease2.Release() }()

	if err := rc.Sync(context.Background()); err != nil {
		t.Fatalf("Sync after restart with AdminAddr + AllowStateReload=true failed: %v", err)
	}
	if rc.Snapshot().ServerAddr != "s2:3389" {
		t.Fatalf("Snapshot().ServerAddr = %q, want s2:3389", rc.Snapshot().ServerAddr)
	}
}

func TestRemoteClientRunSpeedTestReloadsOnTokenRotation(t *testing.T) {
	t.Parallel()

	const tok1 = "speedtest-tok-1"
	const tok2 = "speedtest-tok-2"
	var activeTok atomic.Value
	activeTok.Store(tok1)
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		want := activeTok.Load().(string)
		if r.Header.Get("Authorization") != "Bearer "+want {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			adminapi.WriteJSON(w, http.StatusOK, client.ClientStatusSnapshot{
				State:      client.StateConnected,
				ServerAddr: "203.0.113.20:3389",
			})
		case "/api/v1/logs":
			adminapi.WriteJSON(w, http.StatusOK, []obs.LogEntry{})
		case "/api/v1/speedtest":
			w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			enc := json.NewEncoder(w)
			_ = enc.Encode(client.SpeedTestStreamEvent{
				Type:     "progress",
				Progress: &client.SpeedTestProgress{Phase: 1, Total: 4, Message: "Latency probe..."},
			})
			if fl != nil {
				fl.Flush()
			}
			_ = enc.Encode(client.SpeedTestStreamEvent{
				Type: "report",
				Report: &client.SpeedTestReport{
					ServerAddr:     "203.0.113.20:3389",
					MultiStreams:   4,
					Latency:        client.LatencyResult{ColdTTFB: 12 * time.Millisecond},
					SingleDownload: client.ThroughputResult{Bytes: 1024, Duration: time.Second, MBps: 1.0, Mbps: 8.0},
				},
			})
			if fl != nil {
				fl.Flush()
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	statePath := filepath.Join(t.TempDir(), adminapi.ClientStateFile)
	addr := strings.TrimPrefix(srv.URL, "http://")
	lease1, err := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: addr,
		Token:     tok1,
		StartedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #1: %v", err)
	}
	defer func() { _ = lease1.Release() }()

	rc, err := NewRemoteClient(adminapi.ClientConfig{
		StateFile: statePath,
	})
	if err != nil {
		t.Fatalf("NewRemoteClient: %v", err)
	}
	defer rc.Close()

	if err := rc.Sync(context.Background()); err != nil {
		t.Fatalf("initial Sync: %v", err)
	}

	// Rotate server token and runtime state file before RunSpeedTest.
	activeTok.Store(tok2)
	_ = lease1.Release()
	lease2, err := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: addr,
		Token:     tok2,
		StartedAt: time.Now().UTC().Add(time.Second),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #2: %v", err)
	}
	defer func() { _ = lease2.Release() }()

	hits.Store(0)
	var progressCount int
	rep := rc.RunSpeedTest(context.Background(), client.SpeedTestOptions{}, func(p client.SpeedTestProgress) {
		progressCount++
	})
	if rep.Latency.Error != "" {
		t.Fatalf("RunSpeedTest after token rotation failed: %+v", rep)
	}
	if progressCount != 1 || rep.SingleDownload.Bytes != 1024 {
		t.Fatalf("unexpected RunSpeedTest output: progress=%d rep=%+v", progressCount, rep)
	}
	if hits.Load() != 2 {
		t.Fatalf("speedtest HTTP hits = %d, want 2 (initial 401 + single retry)", hits.Load())
	}
}

func TestNewRemoteClientRejectsWhitespaceTokenWithStateFile(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), "state.json")
	if _, err := NewRemoteClient(adminapi.ClientConfig{
		StateFile: statePath,
		Token:     "   \t  ",
	}); err == nil {
		t.Fatal("expected NewRemoteClient to reject whitespace-only Token when StateFile is set")
	}
}

func TestRemoteClientRestartSameAddrResetsLogCursorViaStartedAt(t *testing.T) {
	t.Parallel()

	const tok = "same-addr-restart-tok"
	var (
		mu        sync.Mutex
		startedAt = time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC)
		logs      = []obs.LogEntry{
			{Seq: 1, Time: startedAt, Level: "INFO", Component: "client", Message: "boot-one"},
			{Seq: 2, Time: startedAt, Level: "INFO", Component: "client", Message: "boot-two"},
		}
		seenSince []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/v1/status":
			adminapi.WriteJSON(w, http.StatusOK, client.ClientStatusSnapshot{
				Version:   "v1.0.0",
				State:     client.StateConnected,
				StartedAt: startedAt,
			})
		case "/api/v1/logs":
			since := r.URL.Query().Get("since_seq")
			seenSince = append(seenSince, since)
			var out []obs.LogEntry
			for _, e := range logs {
				if since == "" || since == "0" || e.Seq > 2 {
					out = append(out, e)
				}
			}
			adminapi.WriteJSON(w, http.StatusOK, out)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rc, err := NewRemoteClient(adminapi.ClientConfig{
		AdminAddr: strings.TrimPrefix(srv.URL, "http://"),
		Token:     tok,
		LogLimit:  50,
	})
	if err != nil {
		t.Fatalf("NewRemoteClient: %v", err)
	}
	defer rc.Close()

	if err := rc.Sync(context.Background()); err != nil {
		t.Fatalf("Sync #1: %v", err)
	}

	mu.Lock()
	startedAt = startedAt.Add(10 * time.Second)
	logs = []obs.LogEntry{{Seq: 1, Time: startedAt, Level: "INFO", Component: "client", Message: "restarted-seq-one"}}
	mu.Unlock()

	if err := rc.Sync(context.Background()); err != nil {
		t.Fatalf("Sync #2: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenSince) != 2 || seenSince[1] != "0" {
		t.Fatalf("seenSince = %v, want since_seq=0 on same-addr daemon restart", seenSince)
	}
	entries := rc.LogStore().Entries()
	if len(entries) != 3 || entries[2].Message != "restarted-seq-one" {
		t.Fatalf("entries = %+v, want restarted-seq-one ingested", entries)
	}
}

func TestRemoteClientExportDiagnosticBundleRedactsSecrets(t *testing.T) {
	t.Parallel()

	const tok = "diag-export-tok"
	const secret = "remote-diag-secret-psk"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/diag-export":
			adminapi.WriteJSON(w, http.StatusOK, client.DiagnosticBundle{
				Build: client.DiagnosticBuildInfo{Version: "v1.0.0+" + secret},
				Config: client.RedactedClientConfig{
					ServerAddr: "rdpbroker://" + secret + "@203.0.113.10:3389",
					SNI:        "sni-" + secret + ".example",
				},
				Snapshot: client.ClientStatusSnapshot{
					Version: "v1.0.0+" + secret,
				},
				Logs: []obs.LogEntry{
					{Seq: 1, Level: "INFO", Message: "leaked " + secret},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rc, err := NewRemoteClient(adminapi.ClientConfig{
		AdminAddr:     strings.TrimPrefix(srv.URL, "http://"),
		Token:         tok,
		ExplicitToken: true,
	})
	if err != nil {
		t.Fatalf("NewRemoteClient: %v", err)
	}
	defer rc.Close()
	rc.LogStore().Redactor().RegisterSecretString(secret)

	outPath := filepath.Join(t.TempDir(), "diag.json")
	written, err := rc.ExportDiagnosticBundle(outPath, client.DiagnosticBundleOptions{})
	if err != nil {
		t.Fatalf("ExportDiagnosticBundle: %v", err)
	}
	raw, err := os.ReadFile(written)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatalf("exported diagnostic bundle still contained secret:\n%s", raw)
	}
}

func TestRemoteClientRunSpeedTestStopsOnFirstReportWithoutWaitingForEOF(t *testing.T) {
	t.Parallel()

	const tok = "speedtest-stop-tok"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/speedtest" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = io.WriteString(w, "{\"type\":\"report\",\"report\":{\"single_download\":{\"bytes\":2048}}}\n")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		// Block until request context is cancelled; client must return promptly on ErrStopStream.
		<-r.Context().Done()
	}))
	defer srv.Close()

	rc, err := NewRemoteClient(adminapi.ClientConfig{
		AdminAddr:     strings.TrimPrefix(srv.URL, "http://"),
		Token:         tok,
		ExplicitToken: true,
	})
	if err != nil {
		t.Fatalf("NewRemoteClient: %v", err)
	}
	defer rc.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rep := rc.RunSpeedTest(ctx, client.SpeedTestOptions{}, nil)
	if rep.SingleDownload.Bytes != 2048 || rep.Latency.Error != "" {
		t.Fatalf("RunSpeedTest did not return report promptly: %+v", rep)
	}
}

func TestRemoteComparisonRejectsOldDaemonAndMissingReport(t *testing.T) {
	var advertised atomic.Bool
	var runs atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/status":
			adminapi.WriteJSON(w, 200, client.ClientStatusSnapshot{State: client.StateConnected, LogLevel: "info", SupportsUploadComparison: advertised.Load()})
		case "/api/v1/logs":
			adminapi.WriteJSON(w, 200, []obs.LogEntry{})
		case "/api/v1/speedtest":
			runs.Add(1)
			w.Header().Set("Content-Type", "application/x-ndjson")
			_ = json.NewEncoder(w).Encode(client.SpeedTestStreamEvent{Type: "report", Report: &client.SpeedTestReport{
				Latency: client.LatencyResult{ColdTTFB: time.Millisecond}, SingleDownload: client.ThroughputResult{Bytes: 1},
				MultiDownload: client.ThroughputResult{Bytes: 1}, SingleUpload: client.ThroughputResult{Bytes: 1},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	rc, err := NewRemoteClient(adminapi.ClientConfig{AdminAddr: strings.TrimPrefix(srv.URL, "http://"), Token: "local-test"})
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	for i := range 2 {
		advertised.Store(i == 1)
		if err := rc.Sync(t.Context()); err != nil {
			t.Fatal(err)
		}
		rep := rc.RunSpeedTest(t.Context(), client.SpeedTestOptions{CompareUploads: true}, nil)
		if rep.Passed() || !strings.Contains(rep.SingleUpload.Error, "Update") || int(runs.Load()) != i {
			t.Fatalf("unexpected fallback: runs=%d report=%s", runs.Load(), rep.Format())
		}
	}
	if rep := rc.RunSpeedTest(t.Context(), client.SpeedTestOptions{}, nil); !rep.Passed() {
		t.Fatalf("ordinary test incompatible with legacy report: %s", rep.Format())
	}
}

func TestRemoteClientSyncStatusOnlySkipsLogs(t *testing.T) {
	t.Parallel()

	const tok = "status-only-token"
	var statusCalls, logCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			statusCalls.Add(1)
			adminapi.WriteJSON(w, http.StatusOK, client.ClientStatusSnapshot{
				State:      client.StateConnected,
				ServerAddr: "198.51.100.10:3389",
				SOCKSAddr:  "127.0.0.1:1080",
				LogLevel:   "debug",
			})
		case "/api/v1/logs":
			logCalls.Add(1)
			adminapi.WriteJSON(w, http.StatusOK, []obs.LogEntry{
				{Seq: 1, Time: time.Now().UTC(), Level: "INFO", Component: "client", Message: "hydrated-later"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rc, err := NewRemoteClient(adminapi.ClientConfig{
		AdminAddr: strings.TrimPrefix(srv.URL, "http://"),
		Token:     tok,
	})
	if err != nil {
		t.Fatalf("NewRemoteClient: %v", err)
	}
	defer rc.Close()

	if err := rc.SyncStatus(t.Context()); err != nil {
		t.Fatalf("SyncStatus: %v", err)
	}
	if statusCalls.Load() != 1 || logCalls.Load() != 0 {
		t.Fatalf("statusCalls=%d logCalls=%d, want 1 and 0", statusCalls.Load(), logCalls.Load())
	}
	if rc.Snapshot().SOCKSAddr != "127.0.0.1:1080" || strings.ToLower(rc.LogStore().Level().String()) != "debug" {
		t.Fatalf("unexpected snapshot=%+v level=%s", rc.Snapshot(), rc.LogStore().Level())
	}
	if rc.LogStore().Len() != 0 {
		t.Fatalf("expected 0 logs after SyncStatus, got %d", rc.LogStore().Len())
	}

	if err := rc.Sync(t.Context()); err != nil {
		t.Fatalf("Sync after SyncStatus: %v", err)
	}
	if logCalls.Load() != 1 || rc.LogStore().Len() != 1 {
		t.Fatalf("expected logs hydrated on Sync: logCalls=%d len=%d", logCalls.Load(), rc.LogStore().Len())
	}
}
