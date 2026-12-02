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
	"runtime"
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

func TestRemoteClientControlsConflictCancelAndDiagExport(t *testing.T) {
	t.Parallel()

	const tok = "controls-token"
	var reconnects atomic.Int32
	var shutdowns atomic.Int32
	var conflictMode atomic.Bool
	var speedCancelled atomic.Bool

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
		case "/api/v1/reconnect":
			reconnects.Add(1)
			adminapi.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
		case "/api/v1/log-level":
			var req struct {
				Level string `json:"level"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			adminapi.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "log_level": strings.ToLower(req.Level)})
		case "/api/v1/preflight":
			if conflictMode.Load() {
				adminapi.WriteJSON(w, http.StatusConflict, map[string]string{"error": "preflight or speedtest already in progress"})
				return
			}
			adminapi.WriteJSON(w, http.StatusOK, client.PreflightReport{
				ServerAddr: "203.0.113.20:3389",
				Stages: []client.PreflightStage{
					{Number: 1, Name: "TCP Dial", Status: client.PreflightPass, Detail: "ok"},
				},
			})
		case "/api/v1/speedtest":
			if conflictMode.Load() {
				adminapi.WriteJSON(w, http.StatusConflict, map[string]string{"error": "preflight or speedtest already in progress"})
				return
			}
			var opts client.SpeedTestOptions
			_ = json.NewDecoder(r.Body).Decode(&opts)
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
			if opts.DownloadURL == "block-until-cancel" {
				<-r.Context().Done()
				speedCancelled.Store(true)
				return
			}
			_ = enc.Encode(client.SpeedTestStreamEvent{
				Type: "report",
				Report: &client.SpeedTestReport{
					ServerAddr:     "203.0.113.20:3389",
					MultiStreams:   4,
					Latency:        client.LatencyResult{ColdTTFB: 10 * time.Millisecond},
					SingleDownload: client.ThroughputResult{Bytes: 1000, Duration: time.Second, MBps: 1.0, Mbps: 8.0},
					MultiDownload:  client.ThroughputResult{Bytes: 2000, Duration: time.Second, MBps: 2.0, Mbps: 16.0},
					SingleUpload:   client.ThroughputResult{Skipped: true},
				},
			})
			if fl != nil {
				fl.Flush()
			}
		case "/api/v1/diag-export":
			raw, _ := io.ReadAll(r.Body)
			var opts client.DiagnosticBundleOptions
			_ = json.Unmarshal(raw, &opts)
			adminapi.WriteJSON(w, http.StatusOK, client.DiagnosticBundle{
				Build:  client.DiagnosticBuildInfo{Version: "v1.0.0"},
				Config: client.RedactedClientConfig{ServerAddr: "203.0.113.20:3389", PSKConfigured: true, PrivacyRedacted: opts.Privacy},
			})
		case "/api/v1/shutdown":
			shutdowns.Add(1)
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

	if err := rc.Reconnect(); err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	if reconnects.Load() != 1 {
		t.Fatalf("reconnects = %d, want 1", reconnects.Load())
	}

	if err := rc.SetLogLevel("debug"); err != nil {
		t.Fatalf("SetLogLevel: %v", err)
	}
	if got := strings.ToLower(rc.LogStore().Level().String()); got != "debug" {
		t.Fatalf("LogStore level after SetLogLevel = %q, want debug", got)
	}

	// Normal preflight.
	pf := rc.RunPreflight(context.Background(), client.PreflightOptions{})
	if !pf.Passed() {
		t.Fatalf("RunPreflight failed: %+v", pf)
	}

	// Normal NDJSON speedtest.
	var gotProgress []int
	stRep := rc.RunSpeedTest(context.Background(), client.SpeedTestOptions{}, func(p client.SpeedTestProgress) {
		gotProgress = append(gotProgress, p.Phase)
	})
	if !stRep.Passed() || len(gotProgress) != 1 || gotProgress[0] != 1 {
		t.Fatalf("unexpected speedtest result: %+v, progress=%v", stRep, gotProgress)
	}

	// Esc cancellation propagates through HTTP request context.
	cancelCtx, cancel := context.WithCancel(context.Background())
	gotPhase1 := make(chan struct{})
	var once sync.Once
	cancelRep := rc.RunSpeedTest(cancelCtx, client.SpeedTestOptions{DownloadURL: "block-until-cancel"}, func(p client.SpeedTestProgress) {
		once.Do(func() {
			close(gotPhase1)
			cancel()
		})
	})
	<-gotPhase1
	if !cancelRep.Cancelled {
		t.Fatalf("expected Cancelled=true on ctx cancel, got %+v", cancelRep)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !speedCancelled.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !speedCancelled.Load() {
		t.Fatal("server did not observe speedtest request cancellation")
	}

	// 409 Conflict surfaced clearly in both preflight and speedtest.
	conflictMode.Store(true)
	pfConflict := rc.RunPreflight(context.Background(), client.PreflightOptions{})
	if pfConflict.Passed() || !pfConflict.Conflict || len(pfConflict.Stages) == 0 {
		t.Fatalf("expected Conflict=true in preflight report, got %+v", pfConflict)
	}
	stConflict := rc.RunSpeedTest(context.Background(), client.SpeedTestOptions{}, nil)
	if stConflict.Passed() || !stConflict.Conflict {
		t.Fatalf("expected Conflict=true in SpeedTestReport, got %+v", stConflict)
	}
	conflictMode.Store(false)

	// ExportDiagnosticBundle writes local 0600 file.
	diagPath := filepath.Join(t.TempDir(), "local-diag.json")
	written, err := rc.ExportDiagnosticBundle(diagPath, client.DiagnosticBundleOptions{Privacy: true})
	if err != nil {
		t.Fatalf("ExportDiagnosticBundle: %v", err)
	}
	if written != diagPath {
		t.Fatalf("written = %q, want %q", written, diagPath)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(diagPath)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %#o, want 0600", info.Mode().Perm())
		}
	}
	rawDiag, err := os.ReadFile(diagPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var bundle client.DiagnosticBundle
	if err := json.Unmarshal(rawDiag, &bundle); err != nil {
		t.Fatalf("Unmarshal diag: %v", err)
	}
	if !bundle.Config.PrivacyRedacted || bundle.Config.ServerAddr != "203.0.113.20:3389" {
		t.Fatalf("unexpected exported bundle: %+v", bundle)
	}

	// Shutdown calls POST /api/v1/shutdown with restart payload.
	if err := rc.Shutdown(context.Background(), true); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if shutdowns.Load() != 1 {
		t.Fatalf("shutdowns = %d, want 1", shutdowns.Load())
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

	callerRedactor := obs.NewLogStore(obs.LogStoreOptions{}).Redactor()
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
