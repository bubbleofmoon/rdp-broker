package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

type mockAdminServer struct {
	mu          sync.Mutex
	snap        server.ServerStatusSnapshot
	token       string
	requireRead bool
	logStore    *obs.LogStore
	logQueries  []string
	linkHostErr error
	nextLink    string
	linkCalls   []string
	levelCalls  []string
}

func newMockAdminServer(snap server.ServerStatusSnapshot, token string) *mockAdminServer {
	store := obs.NewLogStore(obs.LogStoreOptions{LevelString: snap.LogLevel})
	store.Redactor().RegisterSecretString(token)
	return &mockAdminServer{
		snap:     snap,
		token:    token,
		logStore: store,
	}
}

func (m *mockAdminServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.requireRead && r.Header.Get("Authorization") != "Bearer "+m.token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(m.snap)
	})
	mux.HandleFunc("/api/v1/logs", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.requireRead && r.Header.Get("Authorization") != "Bearer "+m.token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		m.logQueries = append(m.logQueries, r.URL.RawQuery)
		var sinceSeq uint64
		if raw := r.URL.Query().Get("since_seq"); raw != "" {
			sinceSeq, _ = strconv.ParseUint(raw, 10, 64)
		}
		limit := 0
		if raw := r.URL.Query().Get("limit"); raw != "" {
			limit, _ = strconv.Atoi(raw)
		}
		entries := m.logStore.QuerySince("", sinceSeq, limit)
		_ = json.NewEncoder(w).Encode(entries)
	})
	mux.HandleFunc("/api/v1/log-level", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.token != "" && r.Header.Get("Authorization") != "Bearer "+m.token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			http.Error(w, "bad content-type", http.StatusUnsupportedMediaType)
			return
		}
		var req struct {
			Level string `json:"level"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m.levelCalls = append(m.levelCalls, req.Level)
		if err := m.logStore.SetLevelString(req.Level); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		m.snap.LogLevel = strings.ToLower(req.Level)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "level": m.snap.LogLevel, "log_level": m.snap.LogLevel})
	})
	mux.HandleFunc("/api/v1/link", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.token != "" && r.Header.Get("Authorization") != "Bearer "+m.token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			http.Error(w, "bad content-type", http.StatusUnsupportedMediaType)
			return
		}
		var req struct {
			Host string `json:"host"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.linkCalls = append(m.linkCalls, req.Host)
		if m.linkHostErr != nil && strings.TrimSpace(req.Host) == "" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": m.linkHostErr.Error()})
			return
		}
		host := strings.TrimSpace(req.Host)
		if host == "" {
			host = m.snap.PublicHost
		}
		link := m.nextLink
		if link == "" {
			addr, rerr := proto.ResolvePublicServerAddr(host, m.snap.ListenAddr)
			if rerr != nil {
				addr = host
			}
			link = fmt.Sprintf("rdpbroker://mock-secret-psk@%s?pin=%s", addr, m.snap.CertPin)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"link":        link,
			"public_host": host,
		})
	})
	return mux
}

func TestRemoteServerBackendPollSyncsStatusAndLogsWithoutDuplicates(t *testing.T) {
	t.Parallel()

	const token = "remote-poll-bearer-token-01"
	snap := testServerSnapshot()
	mock := newMockAdminServer(snap, token)
	mock.requireRead = true
	mock.logStore.Logger("server").Info("first remote entry", "token", token)
	mock.logStore.Logger("server").Info("second remote entry")

	ts := httptest.NewTLSServer(mock.handler())
	defer ts.Close()

	b, err := NewRemoteServerBackend(adminapi.ClientConfig{
		AdminAddr: ts.URL,
		CertPin:   proto.CertPinFromDER(ts.Certificate().Raw).String(),
		Token:     token,
		LogLimit:  50,
	})
	if err != nil {
		t.Fatalf("NewRemoteServerBackend: %v", err)
	}
	defer b.Close()

	if err := b.Sync(context.Background()); err != nil {
		t.Fatalf("first Poll: %v", err)
	}
	gotSnap := b.Snapshot()
	if gotSnap.ActiveSessions != snap.ActiveSessions || gotSnap.PublicHost != snap.PublicHost {
		t.Fatalf("Snapshot() = %+v, want %+v", gotSnap, snap)
	}
	entries := b.LogStore().Entries()
	if len(entries) != 2 {
		t.Fatalf("len(LogStore().Entries()) = %d, want 2", len(entries))
	}
	if strings.Contains(entries[0].FormatPlain(), token) {
		t.Fatalf("local LogStore leaked token: %s", entries[0].FormatPlain())
	}

	// Second poll with no new logs sends since_seq=2 and appends zero duplicates.
	if err := b.Sync(context.Background()); err != nil {
		t.Fatalf("second Poll: %v", err)
	}
	if len(b.LogStore().Entries()) != 2 {
		t.Fatalf("len(LogStore().Entries()) after idle poll = %d, want 2 (no duplicates)", len(b.LogStore().Entries()))
	}

	// Emit a third entry and verify incremental cursor sync.
	mock.logStore.Logger("server").Info("third remote entry")
	if err := b.Sync(context.Background()); err != nil {
		t.Fatalf("third Poll: %v", err)
	}
	entries = b.LogStore().Entries()
	if len(entries) != 3 || entries[2].Message != "third remote entry" {
		t.Fatalf("entries after third poll = %+v, want 3 entries ending in third remote entry", entries)
	}

	mock.mu.Lock()
	queries := append([]string(nil), mock.logQueries...)
	mock.mu.Unlock()
	if len(queries) != 3 || !strings.Contains(queries[0], "since_seq=0") || !strings.Contains(queries[1], "since_seq=2") || !strings.Contains(queries[2], "since_seq=2") {
		t.Fatalf("unexpected log queries: %v", queries)
	}
}

func TestRemoteServerBackendErrorMappingAndRedaction(t *testing.T) {
	t.Parallel()

	const token = "remote-mutate-token-01"
	snap := testServerSnapshot()
	mock := newMockAdminServer(snap, token)
	mock.linkHostErr = server.ErrPublicHostUnresolved

	ts := httptest.NewTLSServer(mock.handler())
	defer ts.Close()

	b, err := NewRemoteServerBackend(adminapi.ClientConfig{
		AdminAddr: ts.URL,
		CertPin:   proto.CertPinFromDER(ts.Certificate().Raw).String(),
		Token:     token,
	})
	if err != nil {
		t.Fatalf("NewRemoteServerBackend: %v", err)
	}
	defer b.Close()

	// 422 Unprocessable Entity maps to server.ErrPublicHostUnresolved for inline prompt.
	if _, err := b.BuildConnectionLink(""); !errors.Is(err, server.ErrPublicHostUnresolved) {
		t.Fatalf("BuildConnectionLink('') err = %v, want errors.Is(server.ErrPublicHostUnresolved)", err)
	}

	// Supplying host override registers returned link/PSK on local Redactor.
	link, err := b.BuildConnectionLink("vpn.remote.test:8443")
	if err != nil {
		t.Fatalf("BuildConnectionLink(override): %v", err)
	}
	if stripped := b.LogStore().Redactor().StripSecrets("generated " + link); strings.Contains(stripped, "mock-secret-psk") || strings.Contains(stripped, "rdpbroker://") {
		t.Fatalf("local redactor did not strip generated link/PSK: %q", stripped)
	}

	// Missing/bad token returns clean auth error without crashing or leaking token.
	bBad, err := NewRemoteServerBackend(adminapi.ClientConfig{
		AdminAddr: ts.URL,
		CertPin:   proto.CertPinFromDER(ts.Certificate().Raw).String(),
		Token:     "wrong-token-value",
	})
	if err != nil {
		t.Fatalf("NewRemoteServerBackend(bad): %v", err)
	}
	defer bBad.Close()
	if err := bBad.SetLogLevel("info"); err == nil || strings.Contains(err.Error(), "wrong-token-value") {
		t.Fatalf("SetLogLevel with bad token = %v, want non-secret error", err)
	}
	if _, err := bBad.BuildConnectionLink("vpn.remote.test"); err == nil || strings.Contains(err.Error(), "wrong-token-value") {
		t.Fatalf("BuildConnectionLink with bad token = %v, want non-secret error", err)
	}

	// Renamed/missing response keys on POST /api/v1/log-level must fail closed instead of falling back.
	srvNoKey := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/log-level" {
			adminapi.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		http.NotFound(w, r)
	}))
	defer srvNoKey.Close()
	bNoKey, err := NewRemoteServerBackend(adminapi.ClientConfig{
		AdminAddr: srvNoKey.URL,
		CertPin:   proto.CertPinFromDER(srvNoKey.Certificate().Raw).String(),
		Token:     token,
	})
	if err != nil {
		t.Fatalf("NewRemoteServerBackend(noKey): %v", err)
	}
	defer bNoKey.Close()
	if err := bNoKey.SetLogLevel("debug"); err == nil {
		t.Fatal("expected SetLogLevel to fail when server response omits level/log_level")
	}
}

func TestRemoteServerBackendDisconnectAndStateFileAutoReattach(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	statePath := filepath.Join(dir, adminapi.ServerStateFile)

	// Server 1 starts and records its runtime state file.
	snap1 := testServerSnapshot()
	snap1.StartedAt = time.Now().Add(-10 * time.Minute).UTC()
	snap1.ActiveSessions = 2
	const token1 = "boot-token-server-1"
	mock1 := newMockAdminServer(snap1, token1)
	mock1.requireRead = true
	mock1.logStore.Logger("server").Info("srv1-entry-1")
	mock1.logStore.Logger("server").Info("srv1-entry-2")
	ts1 := httptest.NewTLSServer(mock1.handler())

	addr1 := ts1.Listener.Addr().String()
	lease1, err := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: addr1,
		CertPin:   proto.CertPinFromDER(ts1.Certificate().Raw).String(),
		Token:     token1,
		StartedAt: snap1.StartedAt,
	})
	if err != nil {
		ts1.Close()
		t.Fatal(err)
	}
	defer func() { _ = lease1.Release() }()

	b, err := NewRemoteServerBackend(adminapi.ClientConfig{
		AdminAddr:        addr1,
		CertPin:          proto.CertPinFromDER(ts1.Certificate().Raw).String(),
		Token:            token1,
		StateFile:        statePath,
		AllowStateReload: true,
		Timeout:          500 * time.Millisecond,
	})
	if err != nil {
		ts1.Close()
		t.Fatal(err)
	}
	defer b.Close()

	if err := b.Sync(context.Background()); err != nil {
		ts1.Close()
		t.Fatalf("initial Poll: %v", err)
	}
	if disc, _ := b.Disconnected(); disc {
		ts1.Close()
		t.Fatal("expected Disconnected() == false after initial Poll")
	}

	// Stop Server 1 and release state lease -> Poll fails and reports disconnected while keeping last snapshot.
	ts1.Close()
	_ = lease1.Release()

	if err := b.Sync(context.Background()); err == nil {
		t.Fatal("expected Poll error after Server 1 stopped")
	}
	if disc, msg := b.Disconnected(); !disc || msg == "" {
		t.Fatalf("Disconnected() = (%v, %q), want (true, non-empty)", disc, msg)
	}
	if b.Snapshot().ActiveSessions != 2 {
		t.Fatalf("expected cached ActiveSessions=2 while disconnected, got %d", b.Snapshot().ActiveSessions)
	}

	// Server 2 starts on a NEW ephemeral port + NEW per-boot token and writes the state file.
	snap2 := testServerSnapshot()
	snap2.StartedAt = time.Now().UTC()
	snap2.ActiveSessions = 7
	const token2 = "boot-token-server-2"
	mock2 := newMockAdminServer(snap2, token2)
	mock2.requireRead = true
	mock2.logStore.Logger("server").Info("srv2-fresh-entry")
	ts2 := httptest.NewTLSServer(mock2.handler())
	defer ts2.Close()

	addr2 := ts2.Listener.Addr().String()
	lease2, err := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: addr2,
		CertPin:   proto.CertPinFromDER(ts2.Certificate().Raw).String(),
		Token:     token2,
		StartedAt: snap2.StartedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease2.Release() }()

	// Next Poll reloads state file, resets since_seq for the new server instance, and auto-reattaches.
	if err := b.Sync(context.Background()); err != nil {
		t.Fatalf("Poll after Server 2 start: %v", err)
	}
	if disc, msg := b.Disconnected(); disc {
		t.Fatalf("expected auto-reattach to clear Disconnected(), got (%v, %q)", disc, msg)
	}
	if b.Snapshot().ActiveSessions != 7 {
		t.Fatalf("Snapshot().ActiveSessions = %d, want 7 from Server 2", b.Snapshot().ActiveSessions)
	}
	entries := b.LogStore().Entries()
	if len(entries) != 3 || entries[2].Message != "srv2-fresh-entry" {
		t.Fatalf("entries after reattach = %+v, want [srv1-entry-1, srv1-entry-2, srv2-fresh-entry]", entries)
	}
	// Verify token2 was registered with local redactor and never leaks.
	if stripped := b.LogStore().Redactor().StripSecrets("leak " + token2); strings.Contains(stripped, token2) {
		t.Fatalf("reloaded token2 not registered with local redactor: %q", stripped)
	}
}

func TestRemoteServerBackendSharesSuppliedRedactor(t *testing.T) {
	t.Parallel()

	const token = "server-shared-redactor-tok"
	const extraSecret = "server-caller-secret-xyz"
	mock := newMockAdminServer(testServerSnapshot(), token)
	mock.logStore.Logger("server").Info("contains " + extraSecret)
	ts := httptest.NewTLSServer(mock.handler())
	defer ts.Close()

	callerRedactor := &obs.Redactor{}
	callerRedactor.RegisterSecretString(extraSecret)

	b, err := NewRemoteServerBackend(adminapi.ClientConfig{
		AdminAddr: ts.URL,
		CertPin:   proto.CertPinFromDER(ts.Certificate().Raw).String(),
		Token:     token,
		Redactor:  callerRedactor,
	})
	if err != nil {
		t.Fatalf("NewRemoteServerBackend: %v", err)
	}
	defer b.Close()

	if b.LogStore().Redactor() != callerRedactor {
		t.Fatal("expected RemoteServerBackend LogStore to share caller-supplied Redactor")
	}
	if err := b.Sync(context.Background()); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	entries := b.LogStore().Entries()
	if len(entries) != 1 || strings.Contains(entries[0].FormatPlain(), extraSecret) {
		t.Fatalf("ingested server log leaked secret: %+v", entries)
	}
}

func TestRemoteServerBackendReloadsTokenOnFastLoopbackRestart(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), adminapi.ServerStateFile)
	snap1 := testServerSnapshot()
	snap1.StartedAt = time.Now().Add(-time.Minute).UTC()
	const token1 = "fast-restart-token-1"
	mock1 := newMockAdminServer(snap1, token1)
	// Legacy loopback GET without mandatory read token (200 even after token rotation).
	mock1.requireRead = false

	snap2 := testServerSnapshot()
	snap2.StartedAt = time.Now().UTC()
	const token2 = "fast-restart-token-2"
	mock2 := newMockAdminServer(snap2, token2)
	mock2.requireRead = false

	var activeMock atomic.Pointer[mockAdminServer]
	activeMock.Store(mock1)

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		activeMock.Load().handler().ServeHTTP(w, r)
	}))
	defer ts.Close()

	addr := ts.Listener.Addr().String()
	lease, err := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: addr,
		CertPin:   proto.CertPinFromDER(ts.Certificate().Raw).String(),
		Token:     token1,
		StartedAt: snap1.StartedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Release() }()

	b, err := NewRemoteServerBackend(adminapi.ClientConfig{
		StateFile: statePath,
		AdminAddr: addr,
		CertPin:   proto.CertPinFromDER(ts.Certificate().Raw).String(),
		Token:     token1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	if err := b.Sync(context.Background()); err != nil {
		t.Fatalf("initial Sync: %v", err)
	}

	// Simulate fast restart on same loopback port with new token2 while GET /status stays 200.
	activeMock.Store(mock2)
	_ = lease.Release()
	lease2, err := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: addr,
		CertPin:   proto.CertPinFromDER(ts.Certificate().Raw).String(),
		Token:     token2,
		StartedAt: snap2.StartedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease2.Release() }()

	// Sync detects StartedAt change despite 200 GET /status and reloads token2.
	if err := b.Sync(context.Background()); err != nil {
		t.Fatalf("Sync after fast restart: %v", err)
	}
	if err := b.SetLogLevel("debug"); err != nil {
		t.Fatalf("SetLogLevel after Sync reload: %v", err)
	}
	if _, err := b.BuildConnectionLink(""); err != nil {
		t.Fatalf("BuildConnectionLink after Sync reload: %v", err)
	}

	// Also verify immediate POST recovery via 401 retry before next Sync tick.
	const token3 = "fast-restart-token-3"
	snap3 := testServerSnapshot()
	snap3.StartedAt = time.Now().Add(time.Second).UTC()
	mock3 := newMockAdminServer(snap3, token3)
	mock3.requireRead = false
	activeMock.Store(mock3)
	_ = lease2.Release()
	lease3, err := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: addr,
		CertPin:   proto.CertPinFromDER(ts.Certificate().Raw).String(),
		Token:     token3,
		StartedAt: snap3.StartedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease3.Release() }()

	if err := b.SetLogLevel("info"); err != nil {
		t.Fatalf("SetLogLevel 401-retry reload: %v", err)
	}
}

func TestRemoteServerBackendRejectsWhitespaceAndNonLoopbackEmptyToken(t *testing.T) {
	t.Parallel()

	if _, err := NewRemoteServerBackend(adminapi.ClientConfig{
		AdminAddr:     "127.0.0.1:9090",
		Token:         "   ",
		ExplicitToken: true,
	}); err == nil {
		t.Fatal("expected NewRemoteServerBackend to reject whitespace-only Token")
	}
	if _, err := NewRemoteServerBackend(adminapi.ClientConfig{
		AdminAddr: "198.51.100.10:9090",
		CertPin:   "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}); err == nil {
		t.Fatal("expected NewRemoteServerBackend to reject non-loopback empty Token without StateFile")
	}
}

func TestRemoteServerBackendLoopbackURLTokenlessAttach(t *testing.T) {
	t.Parallel()

	snap := testServerSnapshot()
	mock := newMockAdminServer(snap, "")
	mock.logStore.Logger("server").Info("loopback url attach entry")

	ts := httptest.NewTLSServer(mock.handler())
	defer ts.Close()

	b, err := NewRemoteServerBackend(adminapi.ClientConfig{
		AdminAddr: ts.URL,
		CertPin:   proto.CertPinFromDER(ts.Certificate().Raw).String(),
	})
	if err != nil {
		t.Fatalf("NewRemoteServerBackend(%q) = %v, want nil", ts.URL, err)
	}
	defer b.Close()

	if err := b.Sync(context.Background()); err != nil {
		t.Fatalf("Sync(%q): %v", ts.URL, err)
	}
	entries := b.LogStore().Entries()
	if len(entries) != 1 || entries[0].Message != "loopback url attach entry" {
		t.Fatalf("entries = %+v, want 1 synced entry", entries)
	}

	for _, okCfg := range []adminapi.ClientConfig{
		{AdminAddr: "https://localhost:9090"},
		{AdminAddr: "https://[::1]:9090"},
		{
			AdminAddr: "https://127.0.0.1:9090",
			CertPin:   "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
	} {
		rb, rerr := NewRemoteServerBackend(okCfg)
		if rerr != nil {
			t.Fatalf("NewRemoteServerBackend(%q) = %v, want nil", okCfg.AdminAddr, rerr)
		}
		rb.Close()
	}

	for _, bad := range []struct {
		cfg     adminapi.ClientConfig
		wantErr string
	}{
		{
			cfg: adminapi.ClientConfig{
				AdminAddr: "https://198.51.100.10:9090",
				CertPin:   "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			},
			wantErr: "non-loopback remote server attach requires Token or StateFile",
		},
		{
			cfg:     adminapi.ClientConfig{AdminAddr: "http://198.51.100.10:9090"},
			wantErr: "refusing plaintext http admin connection",
		},
		{
			cfg:     adminapi.ClientConfig{AdminAddr: "http://0.0.0.0:9090"},
			wantErr: "refusing plaintext",
		},
		{
			cfg:     adminapi.ClientConfig{AdminAddr: "http://[::]:9090"},
			wantErr: "refusing plaintext",
		},
		{
			cfg:     adminapi.ClientConfig{AdminAddr: "0.0.0.0:9090"},
			wantErr: "non-loopback remote server attach requires Token or StateFile",
		},
		{
			cfg:     adminapi.ClientConfig{AdminAddr: "http://user@127.0.0.1:9090"},
			wantErr: "invalid admin address",
		},
		{
			cfg:     adminapi.ClientConfig{AdminAddr: "http://127.0.0.1:9090/?q=1"},
			wantErr: "invalid admin address",
		},
		{
			cfg:     adminapi.ClientConfig{AdminAddr: "http://127.0.0.1:9090/?"},
			wantErr: "invalid admin address",
		},
		{
			cfg:     adminapi.ClientConfig{AdminAddr: "http://127.0.0.1:9090/#panel"},
			wantErr: "invalid admin address",
		},
		{
			cfg:     adminapi.ClientConfig{AdminAddr: "http://127.0.0.1:9090/#"},
			wantErr: "invalid admin address",
		},
		{
			cfg:     adminapi.ClientConfig{AdminAddr: "ftp://127.0.0.1:9090"},
			wantErr: "invalid admin address",
		},
		{
			cfg: adminapi.ClientConfig{
				AdminAddr:     "http://127.0.0.1:9090/?q=1",
				Token:         "tok-query",
				ExplicitToken: true,
			},
			wantErr: "invalid admin address",
		},
		{
			cfg: adminapi.ClientConfig{
				AdminAddr:     "http://127.0.0.1:9090/#panel",
				Token:         "tok-fragment",
				ExplicitToken: true,
			},
			wantErr: "invalid admin address",
		},
	} {
		if _, rerr := NewRemoteServerBackend(bad.cfg); rerr == nil || !strings.Contains(rerr.Error(), bad.wantErr) {
			t.Fatalf("NewRemoteServerBackend(%+v) = %v, want substring %q", bad.cfg, rerr, bad.wantErr)
		}
	}
}

func TestRemoteServerBuildConnectionLinkValidatesAndCanonicalizes(t *testing.T) {
	t.Parallel()

	const tok = "link-validate-tok"
	var replyLink string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/link" {
			adminapi.WriteJSON(w, http.StatusOK, map[string]string{
				"link":        replyLink,
				"public_host": "203.0.113.10:3389",
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	b, err := NewRemoteServerBackend(adminapi.ClientConfig{
		AdminAddr:     srv.URL,
		CertPin:       proto.CertPinFromDER(srv.Certificate().Raw).String(),
		Token:         tok,
		ExplicitToken: true,
	})
	if err != nil {
		t.Fatalf("NewRemoteServerBackend: %v", err)
	}
	defer b.Close()

	for _, bad := range []string{
		"",
		"https://evil.example/payload",
		"rdpbroker://secret@203.0.113.10:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\x1b]52;c;evil\x07",
		strings.Repeat("a", 4100),
	} {
		replyLink = bad
		if got, err := b.BuildConnectionLink(""); err == nil {
			t.Fatalf("BuildConnectionLink(%q) succeeded with %q, want error", bad, got)
		}
	}

	replyLink = "  rdpbroker://canon-psk@203.0.113.10:3389?pin=0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF  "
	got, err := b.BuildConnectionLink("")
	if err != nil {
		t.Fatalf("BuildConnectionLink(valid) failed: %v", err)
	}
	if !strings.HasPrefix(got, "rdpbroker://") || strings.ContainsAny(got, " \x1b") {
		t.Fatalf("BuildConnectionLink returned non-canonical link: %q", got)
	}
}

func TestRemoteServerBackendSyncStatusOnlySkipsLogs(t *testing.T) {
	t.Parallel()

	const tok = "server-status-only-tok"
	snap := testServerSnapshot()
	snap.LogLevel = "debug"
	mock := newMockAdminServer(snap, tok)
	mock.requireRead = true
	mock.logStore.Logger("server").Info("existing server log")

	ts := httptest.NewTLSServer(mock.handler())
	defer ts.Close()

	b, err := NewRemoteServerBackend(adminapi.ClientConfig{
		AdminAddr: ts.URL,
		CertPin:   proto.CertPinFromDER(ts.Certificate().Raw).String(),
		Token:     tok,
	})
	if err != nil {
		t.Fatalf("NewRemoteServerBackend: %v", err)
	}
	defer b.Close()

	if err := b.SyncStatus(t.Context()); err != nil {
		t.Fatalf("SyncStatus: %v", err)
	}
	if b.Snapshot().PublicHost != snap.PublicHost || strings.ToLower(b.LogStore().Level().String()) != "debug" {
		t.Fatalf("unexpected snapshot=%+v level=%s", b.Snapshot(), b.LogStore().Level())
	}
	mock.mu.Lock()
	logQueries := len(mock.logQueries)
	mock.mu.Unlock()
	if logQueries != 0 || b.LogStore().Len() != 0 {
		t.Fatalf("SyncStatus fetched logs: queries=%d len=%d", logQueries, b.LogStore().Len())
	}

	bBad, err := NewRemoteServerBackend(adminapi.ClientConfig{
		AdminAddr: ts.URL,
		CertPin:   proto.CertPinFromDER(ts.Certificate().Raw).String(),
		Token:     "wrong-tok",
	})
	if err != nil {
		t.Fatalf("NewRemoteServerBackend(bad): %v", err)
	}
	defer bBad.Close()
	if err := bBad.SyncStatus(t.Context()); !IsRemoteAuthError(err) {
		t.Fatalf("SyncStatus(wrong token) err=%v, want IsRemoteAuthError", err)
	}
}
