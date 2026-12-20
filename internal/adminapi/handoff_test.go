package adminapi

import (
	"context"
	"log"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

type handshakeRecorder struct{ failed atomic.Int32 }

func (h *handshakeRecorder) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "TLS handshake error") {
		h.failed.Add(1)
	}
	return len(p), nil
}
func TestHandoffRefreshBeforeTLS(t *testing.T) {
	path := filepath.Join(t.TempDir(), "safe", ServerStateFile)
	var events handshakeRecorder
	var changes atomic.Int32
	addr := "127.0.0.1:0"
	start := func(label string) *Host {
		store := obs.NewLogStore(obs.LogStoreOptions{})
		store.Logger("test").Info(label)
		h, err := NewHost(HostConfig{Addr: addr, Token: "local-handoff-" + label, LoopbackOnly: true, LocalMutualTLS: true,
			ErrorLog: log.New(&events, "", 0), LogStore: store, StateFile: path, RegisterRoutes: func(m *http.ServeMux) {
				m.HandleFunc("/api/v1/status", func(w http.ResponseWriter, r *http.Request) { WriteJSON(w, 200, label) })
				m.HandleFunc("/change", func(w http.ResponseWriter, r *http.Request) { changes.Add(1); WriteJSON(w, 200, label) })
			}})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		addr = h.Addr().String()
		return h
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	h := start("first")
	cfg, err := HydrateClientConfig(ClientConfig{StateFile: path, RequireHTTPS: true})
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	store := obs.NewLogStore(obs.LogStoreOptions{})
	syncStatus := func(want string) {
		got, err := SyncStatusAndLogs(ctx, c, SyncOptions[string]{LogStore: store, FailOnReloadErr: true})
		if err != nil || got != want {
			t.Fatalf("wanted %q status, got %q, %v", want, got, err)
		}
	}
	syncStatus("first")
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	h = start("next")
	syncStatus("next")
	syncStatus("next")
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if n := events.failed.Load(); n != 0 {
		t.Fatalf("successful refresh caused %d stale TLS handshake(s)", n)
	}
	h = start("last")
	if err := c.DoJSON(ctx, http.MethodPost, "/change", struct{}{}, nil); err != nil {
		t.Fatal(err)
	}
	syncStatus("last")
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if changes.Load() != 1 || events.failed.Load() != 0 {
		t.Fatal("stale handshake or repeated operation")
	}
	logs := store.Entries()
	if len(logs) != 3 || logs[0].Message != "first" || logs[1].Message != "next" || logs[2].Message != "last" {
		t.Fatal("lost or repeated logs across handoff")
	}
}
