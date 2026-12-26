package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
)

// Use the shipped Windows asset format and real signature, independent of
// the test CLI used by the legacy split-binary tests.
func TestWindowsDashboardUpdateWithoutGitHubCLI(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the published Windows application is amd64")
	}
	logger, _ := newLogger(t)
	srv := startServer(t, logger, "")
	pin, err := proto.ParseCertPin(srv.CertPin())
	if err != nil {
		t.Fatal(err)
	}
	cl := client.New(client.Config{
		ServerAddr: srv.Addr().String(), SOCKSAddr: "127.0.0.1:0",
		PSK: testPSK, CertPins: []proto.CertPin{pin}, LogStore: obs.NewLogStore(obs.LogStoreOptions{}),
	})
	if err := cl.Start(); err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	waitClientConnected(t, cl, 5*time.Second)

	dir := testutil.ExecutableDir(t)
	original := buildVersionTestBinary(t, filepath.Join(dir, "original.exe"), "rdp-broker", "v0.6.1")
	target := filepath.Join(dir, "rdp-broker.exe")
	writeE2ETargetBinary(t, target, original)
	t.Setenv("PATH", t.TempDir())
	var downloads atomic.Int32
	release := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch name := filepath.Base(r.URL.Path); name {
		case "latest":
			_, _ = io.WriteString(w, `{"tag_name":"v0.6.2"}`)
		case "SHA256SUMS.txt", "SHA256SUMS.txt.sigstore.json":
			http.ServeFile(w, r, filepath.Join("..", "releaseverify", "testdata", "v0.6.2", name))
		case "rdp-broker-windows-amd64.exe":
			downloads.Add(1)
			_, _ = io.WriteString(w, "intentionally incorrect asset")
		default:
			http.NotFound(w, r)
		}
	}))
	defer release.Close()
	cfg := release.Client().Transport.(*http.Transport).TLSClientConfig
	service := newE2EUpdater(t, updater.RoleBroker, "v0.6.1", target, release.URL, cfg)
	before := cl.Snapshot().TotalStreams
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	in, keys := io.Pipe()
	defer in.Close()
	defer keys.Close()
	screen := &syncOutputBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- tui.Run(ctx, tui.NewLocalClient(cl), tui.Options{
			Input: in, Output: screen, NoAltScreen: true, Unified: true,
			Version: "v0.6.1", Updater: service, TickInterval: 40 * time.Millisecond,
		})
	}()

	waitForOutputContains(t, screen, "update v0.6.2 [u]", 8*time.Second)
	_, _ = io.WriteString(keys, "u")
	waitForOutputContains(t, screen, "Update to v0.6.2? [y/N]", 5*time.Second)
	if downloads.Load() != 0 {
		t.Fatal("download before confirmation")
	}
	_, _ = io.WriteString(keys, "y")
	waitForOutputContains(t, screen, updater.ErrChecksumMismatch.Error(), 8*time.Second)
	_, _ = io.WriteString(keys, "q")
	_ = keys.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if downloads.Load() != 1 || cl.Snapshot().TotalStreams < before+5 {
		t.Fatal("expected two checks, manifest, bundle and asset over the running client")
	}
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, original) {
		t.Fatal("a damaged asset replaced the installed application")
	}
}

// Exercise the real dashboard key path and production verifier with a
// signed release. All HTTP requests go through the local test client.
func TestWindowsSignedPairDashboard(t *testing.T) {
	fixture := os.Getenv("RDP_BROKER_PAIR_FIXTURE")
	if fixture == "" || runtime.GOARCH != "amd64" {
		t.Skip("run with the signed release fixture from scripts/test_windows_service.ps1")
	}
	logger, _ := newLogger(t)
	srv := startServer(t, logger, "")
	cl := openMeteredClient(t, srv.Addr().String(), srv.CertPin(), 1)
	waitClientConnected(t, cl, 5*time.Second)

	dir := testutil.ExecutableDir(t)
	target := filepath.Join(dir, "rdp-broker.exe")
	launcher := filepath.Join(dir, "rdp-broker-background.exe")
	old := buildVersionTestBinary(t, filepath.Join(dir, "old.exe"), "rdp-broker", "v0.7.4")
	writeE2ETargetBinary(t, target, old)
	writeE2ETargetBinary(t, launcher, []byte("old launcher"))
	if err := securefile.WriteOwnerOnlyFile(filepath.Join(dir, ".rdp-broker.install"), []byte("rdp-broker-v1")); err != nil {
		t.Fatal(err)
	}
	var downloads atomic.Int32
	release := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch name := filepath.Base(r.URL.Path); name {
		case "latest":
			_, _ = io.WriteString(w, `{"tag_name":"v0.7.5"}`)
		case "rdp-broker-windows-amd64.exe":
			downloads.Add(1)
			http.ServeFile(w, r, filepath.Join(fixture, name))
		case "SHA256SUMS.txt", "SHA256SUMS.txt.sigstore.json":
			http.ServeFile(w, r, filepath.Join(fixture, name))
		default:
			http.NotFound(w, r)
		}
	}))
	defer release.Close()
	t.Setenv("PATH", t.TempDir())
	for _, current := range []string{"v0.7.4", "v0.7.5"} {
		t.Run(current, func(t *testing.T) {
			prompt, complete := "Update to v0.7.5?", "Updated to v0.7.5"
			if current == "v0.7.5" {
				if err := os.Remove(launcher); err != nil {
					t.Fatal(err)
				}
				prompt, complete = "Repair Windows launcher for v0.7.5?", "Windows launcher repaired"
			}
			cfg := release.Client().Transport.(*http.Transport).TLSClientConfig
			service := newE2EUpdater(t, updater.RoleBroker, current, target, release.URL, cfg)
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
			defer cancel()
			in, keys := io.Pipe()
			defer in.Close()
			defer keys.Close()
			screen := &syncOutputBuffer{}
			done := make(chan error, 1)
			before := cl.Snapshot().TotalStreams
			go func() {
				done <- tui.Run(ctx, tui.NewLocalClient(cl), tui.Options{
					Input: in, Output: screen, NoAltScreen: true, Unified: true, NoUpdateCheck: true,
					Version: current, Updater: service, TickInterval: 40 * time.Millisecond,
				})
			}()
			waitForOutputContains(t, screen, "CONNECTED", 10*time.Second)
			_, _ = io.WriteString(keys, "u")
			waitForOutputContains(t, screen, prompt, 12*time.Second)
			if current == "v0.7.4" && downloads.Load() != 0 {
				t.Fatal("downloaded without consent")
			}
			_, _ = io.WriteString(keys, "y")
			waitForOutputContains(t, screen, complete, 25*time.Second)
			_, _ = io.WriteString(keys, "q")
			_ = keys.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if downloads.Load() != 1 || cl.Snapshot().TotalStreams < before+5 {
				t.Fatal("unexpected download count or route")
			}
			for path, want := range map[string]string{
				target:   "06f6580f60bec989ddff2d6de95f8677b62bc801ed30943ed8e99f8984ab45ce",
				launcher: "aab9c90d7deed9b0228c63833b3cf743985a65467ace0e84f4f7d5dc80ae2a8e",
			} {
				data, err := os.ReadFile(path)
				if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != want {
					t.Fatalf("wrong %s after update", filepath.Base(path))
				}
			}
		})
	}
}
