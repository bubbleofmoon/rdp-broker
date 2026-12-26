package cli

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/updater"
)

func TestUpdateConfirmation(t *testing.T) {
	for _, reply := range []string{"y\r\n", "Y\n", " y ", "\ufeffy\r\n", "\ufeffY\n"} {
		if !ConfirmUpdate(strings.NewReader(reply)) {
			t.Errorf("rejected explicit confirmation %q", reply)
		}
	}
	for _, reply := range []string{"", "\r\n", "\ufeff\r\n", "n\ny\n", "yes\n", "y n\n", "\ufeff\ufeffy\n", "y\x00\n", "y" + strings.Repeat(" ", 128)} {
		if ConfirmUpdate(strings.NewReader(reply)) {
			t.Errorf("accepted ambiguous confirmation %q", reply)
		}
	}
}

func TestSignalContext(t *testing.T) {
	t.Parallel()

	t.Run("nil_channel_cancels_cleanly", func(t *testing.T) {
		ctx, cancel := SignalContext(nil)
		if ctx.Err() != nil {
			t.Fatalf("unexpected ctx.Err() before cancel: %v", ctx.Err())
		}
		cancel()
		if ctx.Err() != context.Canceled {
			t.Fatalf("ctx.Err() = %v, want context.Canceled", ctx.Err())
		}
	})

	t.Run("cancels_on_signal_and_on_cancel_call", func(t *testing.T) {
		sigCh := make(chan os.Signal, 1)
		ctx, cancel := SignalContext(sigCh)
		defer cancel()

		sigCh <- os.Interrupt
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("SignalContext did not cancel after signal")
		}

		// Explicit cancel after no signal also stops cleanly and is idempotent.
		sigCh2 := make(chan os.Signal, 1)
		ctx2, cancel2 := SignalContext(sigCh2)
		cancel2()
		cancel2()
		if ctx2.Err() != context.Canceled {
			t.Fatalf("ctx2.Err() = %v, want context.Canceled", ctx2.Err())
		}
	})
}

func TestNewLogStore(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	store, err := NewLogStore("debug", &buf)
	if err != nil {
		t.Fatalf("NewLogStore(debug): %v", err)
	}
	store.Logger("test").Debug("hello-cli-runtime")
	if !strings.Contains(buf.String(), "hello-cli-runtime") {
		t.Fatalf("expected plainWriter to receive debug log, got %q", buf.String())
	}

	if _, err := NewLogStore("bogus-level", nil); err == nil {
		t.Fatal("expected error for invalid log level")
	}
}

func TestRunUpdateWritesBannerAndPropagatesContextCancel(t *testing.T) {
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "blocked", http.StatusForbidden)
	}))
	defer proxySrv.Close()
	t.Setenv("HTTPS_PROXY", proxySrv.URL)
	t.Setenv("https_proxy", proxySrv.URL)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var out bytes.Buffer
	err := RunUpdate(ctx, updater.Options{
		Role:           updater.RoleServer,
		CurrentVersion: "v1.0.0",
		CachePath:      t.TempDir() + "/cache.json",
	}, &out, "Restart: sudo systemctl restart rdp-broker-server")
	if err == nil {
		t.Fatal("expected error for canceled context")
	}
	if !strings.Contains(out.String(), "Checking for rdp-broker-server updates (current: v1.0.0)...") {
		t.Fatalf("unexpected RunUpdate stdout: %q", out.String())
	}
}
