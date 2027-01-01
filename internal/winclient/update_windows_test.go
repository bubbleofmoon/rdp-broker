package winclient

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/winservice"
)

// Local HTTPS endpoints exercise the same authenticated status check as
// the installed service. No request touches the workstation's SCM.
func versionEndpoint(t *testing.T, version string) adminapi.RuntimeState {
	t.Helper()
	var state adminapi.RuntimeState
	const address = "127.0.0.1:9001"
	h, err := adminapi.NewHost(adminapi.HostConfig{
		Addr: "127.0.0.1:0", LoopbackOnly: true, LocalMutualTLS: true,
		Token: "local-test-only", LogStore: obs.NewLogStore(obs.LogStoreOptions{}),
		PublishState: func(s adminapi.RuntimeState) error { state = s; return nil },
		RegisterRoutes: func(mux *http.ServeMux) {
			mux.HandleFunc("/api/v1/status", func(w http.ResponseWriter, _ *http.Request) {
				adminapi.WriteJSON(w, http.StatusOK, map[string]string{"socks_addr": address, "version": version})
			})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	state.SOCKSAddr = address
	return state
}

func TestVersionedServiceRefresh(t *testing.T) {
	old, next := versionEndpoint(t, "v0.6.4"), versionEndpoint(t, "v0.7.2")
	unchanged := versionEndpoint(t, "v0.6.4")
	for _, tc := range []struct {
		name, from, target                string
		after                             adminapi.RuntimeState
		stopped, decline, reviewedStopped bool
		wantCall, wantOK                  bool
	}{
		{name: "local", from: "v0.6.4", target: "v0.7.2", after: next, wantCall: true, wantOK: true},
		{name: "installer", target: "v0.7.2", after: next, wantCall: true, wantOK: true},
		{name: "stopped_installer", target: "v0.7.2", stopped: true, wantCall: true, wantOK: true},
		{name: "started_after_stopped_prompt", target: "v0.7.2", reviewedStopped: true, after: next},
		{name: "confirmed_stopped", target: "v0.7.2", reviewedStopped: true, stopped: true, wantCall: true, wantOK: true},
		{name: "stopped_after_prompt", from: "v0.6.4", target: "v0.7.2", stopped: true},
		{name: "declined", from: "v0.6.4", target: "v0.7.2", decline: true, wantCall: true},
		{name: "changed_after_prompt", from: "v0.6.3", target: "v0.7.2"},
		{name: "downgrade", from: "v0.6.4", target: "v0.6.3"},
		{name: "installer_behind_service", target: "v0.6.3"},
		{name: "same_identity", from: "v0.6.4", target: "v0.7.2", after: old, wantCall: true},
		{name: "new_process_old_build", from: "v0.6.4", target: "v0.7.2", after: unchanged, wantCall: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			live := func() (adminapi.RuntimeState, error) {
				if tc.stopped {
					return adminapi.RuntimeState{}, adminapi.ErrNoRuntimeState
				}
				if called {
					return tc.after, nil
				}
				return old, nil
			}
			request := func(action string) error {
				expected := "update"
				if tc.stopped {
					expected = "update-stopped"
				}
				if called || action != expected {
					t.Fatal("unexpected service operation")
				}
				called = true
				if tc.decline {
					return winservice.ErrDeclined
				}
				return nil
			}
			from := ServiceState{Version: tc.from, Running: tc.from != ""}
			if tc.reviewedStopped {
				from = ServiceState{Version: "v0.6.4"}
			}
			installedVer := func(context.Context) (string, error) {
				if tc.from != "" {
					return tc.from, nil
				}
				return "v0.6.4", nil
			}
			err := refreshService(t.Context(), from, tc.target, live, installedVer, request)
			if called != tc.wantCall || (err == nil) != tc.wantOK || (tc.decline && !errors.Is(err, winservice.ErrDeclined)) {
				t.Fatalf("service update called=%t, error=%v", called, err)
			}
		})
	}
}
