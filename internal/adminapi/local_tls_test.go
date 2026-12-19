package adminapi

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

// Model the credentials available to a different local UID or Windows SID:
// possession of its own runtime file, even together with the target's token
// and certificate pin, must not get an HTTP response from the target.
func TestLocalAdminRejectsForeignAndStaleIdentityBeforeHTTP(t *testing.T) {
	const token = "fixture-known-bearer"
	var requests atomic.Int32
	start := func(path string) (*Host, RuntimeState) {
		t.Helper()
		h, err := NewHost(HostConfig{Addr: "127.0.0.1:0", Token: token, LoopbackOnly: true, LocalMutualTLS: true,
			StateFile: path, RegisterRoutes: func(m *http.ServeMux) {
				m.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					WriteJSON(w, http.StatusOK, struct{}{})
				})
			}})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		st, err := LookupLiveRuntimeState(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.AdminScheme != "https" || st.CertPin == "" || st.ClientIdentity == "" || st.PID != os.Getpid() {
			t.Fatal("missing protected local credentials")
		}
		return h, st
	}
	path := filepath.Join(t.TempDir(), "owner", ClientStateFile)
	first, prior := start(path)
	_, foreign := start(filepath.Join(t.TempDir(), "other", ClientStateFile))
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	_, current := start(path)
	access := func(identity, bearer string) error {
		t.Helper()
		c, err := NewClient(ClientConfig{AdminAddr: current.AdminAddr, RequireHTTPS: true, CertPin: current.CertPin, ClientIdentity: identity, Token: bearer, Timeout: 3 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.DoJSON(context.Background(), http.MethodGet, "/check", nil, nil)
	}
	for name, identity := range map[string]string{"missing": "", "other account": foreign.ClientIdentity, "previous boot": prior.ClientIdentity} {
		t.Run(name, func(t *testing.T) {
			err := access(identity, token)
			var httpErr *StatusError
			var tlsErr tls.AlertError
			if err == nil || errors.As(err, &httpErr) || requests.Load() != 0 {
				t.Fatalf("client reached HTTP with an unauthorized local identity: %v", err)
			}
			// TLS 1.3 can report a rejected client certificate on the first
			// read, after the client has written its handshake flight.
			if errors.As(err, &tlsErr) {
				t.Logf("peer rejected TLS authentication: %v", tlsErr)
			}
		})
	}
	if err := access(current.ClientIdentity, "wrong"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("bearer check: %v", err)
	}
	if err := access(current.ClientIdentity, token); err != nil || requests.Load() != 1 {
		t.Fatalf("owner access: %v", err)
	}
}

func TestLocalAdminServiceStoreReattachesAfterRotation(t *testing.T) {
	var current RuntimeState
	start := func() *Host {
		t.Helper()
		h, err := NewHost(HostConfig{Addr: "127.0.0.1:0", LoopbackOnly: true, Token: "unchanged-token", LocalMutualTLS: true,
			LogStore:     obs.NewLogStore(obs.LogStoreOptions{}),
			PublishState: func(st RuntimeState) error { current = st; return nil },
			RegisterRoutes: func(m *http.ServeMux) {
				m.HandleFunc("/api/v1/status", func(w http.ResponseWriter, r *http.Request) { WriteJSON(w, 200, struct{}{}) })
			}})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		return h
	}
	first := start()
	c, err := NewClient(ClientConfig{LoadState: func() (RuntimeState, error) { return current, nil }, RequireHTTPS: true, AllowStateReload: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < 2; i++ {
		if _, err := SyncStatusAndLogs(t.Context(), c, SyncOptions[struct{}]{FailOnReloadErr: true}); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			start()
		}
	}
}
