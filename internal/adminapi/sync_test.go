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
