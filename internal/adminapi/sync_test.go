package adminapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

func TestSyncStatusOnlySkipsLogsAndFailsClosed(t *testing.T) {
	t.Parallel()

	type statusSnap struct {
		State     string    `json:"state"`
		StartedAt time.Time `json:"started_at"`
	}

	var statusCalls, logCalls atomic.Int32
	var reject atomic.Bool
	startedAt := time.Now().UTC().Truncate(time.Second)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reject.Load() {
			WriteError(w, http.StatusUnauthorized, "bad token")
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			statusCalls.Add(1)
			WriteJSON(w, http.StatusOK, statusSnap{State: "connected", StartedAt: startedAt})
		case "/api/v1/logs":
			logCalls.Add(1)
			WriteJSON(w, http.StatusOK, []obs.LogEntry{{Seq: 1, Message: "hydrated"}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := NewClient(ClientConfig{
		AdminAddr:     srv.URL,
		HTTPClient:    srv.Client(),
		Token:         "valid-token",
		ExplicitToken: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	c.markDisconnected(errors.New("prior"))
	snap, err := SyncStatusOnly[statusSnap](t.Context(), c, SyncOptions[statusSnap]{
		StartedAt: func(s statusSnap) time.Time { return s.StartedAt },
	})
	if err != nil {
		t.Fatalf("SyncStatusOnly: %v", err)
	}
	if snap.State != "connected" || c.Disconnected() {
		t.Fatalf("snap=%+v disconnected=%v, want connected and false", snap, c.Disconnected())
	}
	if statusCalls.Load() != 1 || logCalls.Load() != 0 {
		t.Fatalf("statusCalls=%d logCalls=%d, want 1 and 0", statusCalls.Load(), logCalls.Load())
	}

	logs := obs.NewLogStore(obs.LogStoreOptions{})
	if _, err := SyncStatusAndLogs[statusSnap](t.Context(), c, SyncOptions[statusSnap]{
		LogStore:  logs,
		StartedAt: func(s statusSnap) time.Time { return s.StartedAt },
	}); err != nil {
		t.Fatalf("SyncStatusAndLogs after SyncStatusOnly: %v", err)
	}
	if logCalls.Load() != 1 || logs.Len() != 1 {
		t.Fatalf("logCalls=%d logs=%d, want 1 and 1", logCalls.Load(), logs.Len())
	}

	reject.Store(true)
	if _, err := SyncStatusOnly[statusSnap](t.Context(), c, SyncOptions[statusSnap]{}); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("SyncStatusOnly on 401 err=%v, want ErrUnauthorized", err)
	}
	if !c.Disconnected() {
		t.Fatal("expected Disconnected()=true after 401")
	}

	reloadErr := errors.New("state unavailable")
	cReload, err := NewClient(ClientConfig{
		LoadState: func() (RuntimeState, error) {
			return RuntimeState{}, reloadErr
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cReload.Close()

	if _, err := SyncStatusOnly[statusSnap](context.Background(), cReload, SyncOptions[statusSnap]{
		FailOnReloadErr: true,
	}); !errors.Is(err, reloadErr) {
		t.Fatalf("SyncStatusOnly reload err=%v, want %v", err, reloadErr)
	}
	if !cReload.Disconnected() {
		t.Fatal("expected Disconnected()=true after reload error")
	}
}

func TestSyncStartedAtRestartReloadErrorFailsClosed(t *testing.T) {
	t.Parallel()

	type statusSnap struct {
		StartedAt time.Time `json:"started_at"`
	}

	t1 := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	t2 := t1.Add(30 * time.Second)
	var currentStart atomic.Int64
	currentStart.Store(t1.Unix())

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/status":
			WriteJSON(w, http.StatusOK, statusSnap{StartedAt: time.Unix(currentStart.Load(), 0).UTC()})
		case "/api/v1/logs":
			WriteJSON(w, http.StatusOK, []obs.LogEntry{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	reloadErr := errors.New("state reload failed after restart")
	var failReload atomic.Bool
	c, err := NewClient(ClientConfig{
		AdminAddr:  srv.URL,
		HTTPClient: srv.Client(),
		LoadState: func() (RuntimeState, error) {
			if failReload.Load() {
				return RuntimeState{}, reloadErr
			}
			return RuntimeState{AdminAddr: srv.URL, AdminScheme: "https"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	opts := SyncOptions[statusSnap]{
		FailOnReloadErr: true,
		StartedAt:       func(s statusSnap) time.Time { return s.StartedAt },
	}
	if _, err := SyncStatusOnly[statusSnap](t.Context(), c, opts); err != nil {
		t.Fatalf("initial SyncStatusOnly: %v", err)
	}

	currentStart.Store(t2.Unix())
	failReload.Store(true)
	for attempt := 1; attempt <= 2; attempt++ {
		if _, err := SyncStatusOnly[statusSnap](t.Context(), c, opts); !errors.Is(err, reloadErr) {
			t.Fatalf("attempt %d: SyncStatusOnly after restart reload err=%v, want %v", attempt, err, reloadErr)
		}
		if !c.Disconnected() {
			t.Fatalf("attempt %d: expected Disconnected()=true when StartedAt reload fails", attempt)
		}
		c.mu.RLock()
		gotStart := c.lastStartedAt
		c.mu.RUnlock()
		if !gotStart.Equal(t1) {
			t.Fatalf("attempt %d: lastStartedAt=%v, want preserved %v", attempt, gotStart, t1)
		}
	}

	failReload.Store(false)
	if _, err := SyncStatusOnly[statusSnap](t.Context(), c, opts); err != nil {
		t.Fatalf("SyncStatusOnly after reload recovered: %v", err)
	}
	if c.Disconnected() {
		t.Fatal("expected Disconnected()=false after reload recovered")
	}
	c.mu.RLock()
	gotRecoveredStart := c.lastStartedAt
	c.mu.RUnlock()
	if !gotRecoveredStart.Equal(t2) {
		t.Fatalf("recovered lastStartedAt=%v, want %v", gotRecoveredStart, t2)
	}
}

func TestSyncStartedAtRestartToleratedReloadCommitsTimestampAndPreservesCursor(t *testing.T) {
	t.Parallel()

	type statusSnap struct {
		StartedAt time.Time `json:"started_at"`
	}

	t1 := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	t2 := t1.Add(30 * time.Second)
	var currentStart atomic.Int64
	currentStart.Store(t1.Unix())
	var sinceZeroCalls atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/status":
			WriteJSON(w, http.StatusOK, statusSnap{StartedAt: time.Unix(currentStart.Load(), 0).UTC()})
		case "/api/v1/logs":
			since := r.URL.Query().Get("since_seq")
			if since == "0" {
				sinceZeroCalls.Add(1)
				WriteJSON(w, http.StatusOK, []obs.LogEntry{{Seq: 1, Message: "boot-log"}})
				return
			}
			WriteJSON(w, http.StatusOK, []obs.LogEntry{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := NewClient(ClientConfig{
		AdminAddr:  srv.URL,
		HTTPClient: srv.Client(),
		LoadState: func() (RuntimeState, error) {
			return RuntimeState{}, errors.New("tolerated reload failure")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	logs := obs.NewLogStore(obs.LogStoreOptions{})
	opts := SyncOptions[statusSnap]{
		LogStore:        logs,
		FailOnReloadErr: false,
		StartedAt:       func(s statusSnap) time.Time { return s.StartedAt },
	}
	if _, err := SyncStatusAndLogs[statusSnap](t.Context(), c, opts); err != nil {
		t.Fatalf("initial SyncStatusAndLogs: %v", err)
	}

	currentStart.Store(t2.Unix())
	if _, err := SyncStatusAndLogs[statusSnap](t.Context(), c, opts); err != nil {
		t.Fatalf("restart SyncStatusAndLogs: %v", err)
	}
	c.mu.RLock()
	gotStart := c.lastStartedAt
	c.mu.RUnlock()
	if !gotStart.Equal(t2) {
		t.Fatalf("lastStartedAt=%v, want committed %v", gotStart, t2)
	}
	countAfterRestart := sinceZeroCalls.Load()
	logsAfterRestart := logs.Len()

	if _, err := SyncStatusAndLogs[statusSnap](t.Context(), c, opts); err != nil {
		t.Fatalf("follow-up SyncStatusAndLogs: %v", err)
	}
	if sinceZeroCalls.Load() != countAfterRestart || logs.Len() != logsAfterRestart {
		t.Fatalf("follow-up poll reset cursor: sinceZero=%d->%d logs=%d->%d",
			countAfterRestart, sinceZeroCalls.Load(), logsAfterRestart, logs.Len())
	}
}
