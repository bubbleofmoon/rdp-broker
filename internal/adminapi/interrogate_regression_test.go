package adminapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func TestOverlappingLogPollsKeepMonotonicCursor(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	emptySnapshot, release := make(chan struct{}), make(chan struct{})
	var polls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/status" {
			WriteJSON(w, http.StatusOK, struct{}{})
			return
		}
		entries := []obs.LogEntry{}
		if polls.Add(1) == 1 {
			close(emptySnapshot)
			select {
			case <-ctx.Done():
				return
			case <-release:
			}
		} else if r.URL.Query().Get("since_seq") == "0" {
			entries = append(entries, obs.LogEntry{Seq: 1, Message: "started"})
		}
		WriteJSON(w, http.StatusOK, entries)
	}))
	defer server.Close()
	defer cancel()
	c, err := NewClient(ClientConfig{AdminAddr: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	logs := obs.NewLogStore(obs.LogStoreOptions{})
	poll := func() error {
		_, err := SyncStatusAndLogs(ctx, c, SyncOptions[struct{}]{LogStore: logs})
		return err
	}
	first := make(chan error, 1)
	go func() { first <- poll() }()
	select {
	case <-emptySnapshot:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := poll(); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	cursor := c.lastSeq
	if err := poll(); err != nil {
		t.Fatal(err)
	}
	if cursor != 1 || logs.Len() != 1 {
		t.Fatalf("cursor=%d entries=%d, want 1 and 1", cursor, logs.Len())
	}
}

func TestTokenlessLoopbackMTLSStaleStateRecovery(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), "run", ClientStateFile)
	h1, err := NewHost(HostConfig{
		Addr:           "127.0.0.1:0",
		LoopbackOnly:   true,
		LocalMutualTLS: true,
		StateFile:      statePath,
	})
	if err != nil {
		t.Fatalf("NewHost #1: %v", err)
	}
	if err := h1.Start(); err != nil {
		t.Fatalf("Host #1 Start: %v", err)
	}
	rawState, err := os.ReadFile(statePath)
	if err != nil {
		_ = h1.Close()
		t.Fatalf("ReadFile state: %v", err)
	}
	if err := h1.Close(); err != nil {
		t.Fatalf("Host #1 Close: %v", err)
	}
	if err := securefile.WriteOwnerOnlyFile(statePath, rawState); err != nil {
		t.Fatalf("restore crashed state file: %v", err)
	}
	if _, lookupErr := LookupLiveRuntimeState(statePath); !errors.Is(lookupErr, ErrStaleRuntimeState) {
		t.Fatalf("LookupLiveRuntimeState err = %v, want ErrStaleRuntimeState", lookupErr)
	}
	h2, err := NewHost(HostConfig{
		Addr:           "127.0.0.1:0",
		LoopbackOnly:   true,
		LocalMutualTLS: true,
		StateFile:      statePath,
	})
	if err != nil {
		t.Fatalf("NewHost #2: %v", err)
	}
	if err := h2.Start(); err != nil {
		t.Fatalf("Host #2 Start failed: %v", err)
	}
	_ = h2.Close()
}

func TestSyncLogsRecoversAfterServerSequenceReset(t *testing.T) {
	var restarted atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/status" {
			WriteJSON(w, http.StatusOK, struct{}{})
			return
		}
		if !restarted.Load() {
			WriteJSON(w, http.StatusOK, []obs.LogEntry{{Seq: 10, Message: "before-restart"}})
			return
		}
		if r.URL.Query().Get("since_seq") == "0" {
			WriteJSON(w, http.StatusOK, []obs.LogEntry{{Seq: 1, Message: "after-restart"}})
			return
		}
		WriteJSON(w, http.StatusOK, []obs.LogEntry{})
	}))
	defer server.Close()

	c, err := NewClient(ClientConfig{AdminAddr: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	logs := obs.NewLogStore(obs.LogStoreOptions{})
	if _, err := SyncStatusAndLogs(t.Context(), c, SyncOptions[struct{}]{LogStore: logs}); err != nil {
		t.Fatal(err)
	}
	if c.lastSeq != 10 {
		t.Fatalf("initial lastSeq = %d, want 10", c.lastSeq)
	}

	restarted.Store(true)
	c.markDisconnected(errors.New("transient"))
	if _, err := SyncStatusAndLogs(t.Context(), c, SyncOptions[struct{}]{LogStore: logs}); err != nil {
		t.Fatal(err)
	}
	if c.lastSeq != 1 || logs.Len() != 2 {
		t.Fatalf("after restart lastSeq=%d logs=%d, want 1 and 2", c.lastSeq, logs.Len())
	}
}
