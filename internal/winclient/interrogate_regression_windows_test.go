package winclient

import (
	"context"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
)

func TestRefreshServiceBlocksDowngradeAndDevOverwrite(t *testing.T) {
	t.Run("stopped_downgrade_refused", func(t *testing.T) {
		called := false
		err := refreshService(
			t.Context(),
			ServiceState{},
			"v0.6.4",
			func() (adminapi.RuntimeState, error) { return adminapi.RuntimeState{}, adminapi.ErrNoRuntimeState },
			func(context.Context) (string, error) { return "v0.7.5", nil },
			func(string) error { called = true; return nil },
		)
		if err == nil || called {
			t.Fatalf("expected downgrade refusal without request, got err=%v called=%t", err, called)
		}
	})

	t.Run("stopped_dev_over_stable_refused", func(t *testing.T) {
		called := false
		err := refreshService(
			t.Context(),
			ServiceState{},
			"dev",
			func() (adminapi.RuntimeState, error) { return adminapi.RuntimeState{}, adminapi.ErrNoRuntimeState },
			func(context.Context) (string, error) { return "v0.7.5", nil },
			func(string) error { called = true; return nil },
		)
		if err == nil || called {
			t.Fatalf("expected dev-over-stable refusal without request, got err=%v called=%t", err, called)
		}
	})

	t.Run("running_dev_over_stable_refused", func(t *testing.T) {
		stableRunning := versionEndpoint(t, "v0.7.5")
		called := false
		err := refreshService(
			t.Context(),
			ServiceState{},
			"dev",
			func() (adminapi.RuntimeState, error) { return stableRunning, nil },
			func(context.Context) (string, error) { return "v0.7.5", nil },
			func(string) error { called = true; return nil },
		)
		if err == nil || called {
			t.Fatalf("expected running dev-over-stable refusal without request, got err=%v called=%t", err, called)
		}
	})
}
