package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
	"github.com/bubbleofmoon/rdp-broker/internal/winclient"
	"github.com/bubbleofmoon/rdp-broker/internal/winservice"
	"golang.org/x/sys/windows"
)

// The hosted test runs from the installation path so that the service
// request uses the application that just replaced this running image.
// Route the updater's read-only version probe through the real command.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "-version" {
		main()
	}
	os.Exit(m.Run())
}

func TestInstalledWindowsServiceUpdate(t *testing.T) {
	files := os.Getenv("RDP_BROKER_PAIR_FIXTURE")
	if files == "" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" ||
		os.Getenv("RDP_BROKER_TEST_SERVICE") != "1" || version.Version != "v0.7.4" {
		t.Skip("requires the disposable Windows service fixture")
	}
	root, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "rdp-broker")
	if path, err := os.Executable(); err != nil || !strings.EqualFold(path, filepath.Join(dir, "rdp-broker.exe")) {
		t.Fatal("expected to run from the test installation")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	if service, err := winclient.InspectService(ctx); err != nil || !service.Running || service.Version != version.Version {
		t.Fatal("expected a running service matching the test app")
	}
	if err := winservice.Stop(); err != nil {
		t.Fatal(err)
	}
	approved, err := winclient.InspectService(ctx)
	if err != nil || approved.Running || approved.Version != version.Version {
		t.Fatal("expected a stopped service at confirmation")
	}
	var started adminapi.RuntimeState
	var start sync.Once
	opts := updater.Options{
		Role: updater.RoleBroker, CurrentVersion: version.Version, CachePath: filepath.Join(t.TempDir(), "cache"),
		TransportFunc: func(string) http.RoundTripper {
			// Simulate an independent start after consent, as the
			// updater opens the release route.
			start.Do(func() {
				var err error
				started, err = winservice.Start()
				if err != nil {
					t.Fatal(err)
				}
			})
			return testutil.SignedWindowsFixture(files)
		},
	}
	u := windowsUpdater{updater.New(opts)}
	result, err := u.update(ctx, "", "v0.7.5", approved)
	if err == nil || !result.Updated || started.PID == 0 {
		t.Fatal("stopped-service confirmation should not authorize a live restart")
	}
	if err := winservice.Request(winservice.UpdateStopped); err == nil {
		t.Fatal("elevated operation accepted a newly running service")
	}
	if current, err := winservice.LiveState(); err != nil || current != started {
		t.Fatal("the new service instance was interrupted")
	}
	t.Log("PASS stopped-service consent preserved the newly started instance")
	// The next, explicitly approved live update can reuse the verified pair.
	previous, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(started.PID))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(previous)
	result, err = u.Update(ctx, "", "v0.7.5")
	if err != nil || !result.Updated || result.LauncherOnly {
		t.Fatalf("service update failed: %v", err)
	}
	if state, err := windows.WaitForSingleObject(previous, 0); err != nil || state != windows.WAIT_OBJECT_0 {
		t.Fatal("the previous service process still holds the old application")
	}
	t.Log("PASS previous service process exited before update success")
	before, err := winservice.LiveState()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "rdp-broker-background.exe")); err != nil {
		t.Fatal(err)
	}
	opts.CurrentVersion = "v0.7.5"
	u = windowsUpdater{updater.New(opts)}
	check, err := u.Check(ctx, "", true)
	if err != nil || !check.LauncherRepair {
		t.Fatalf("did not offer launcher-only repair: %v", err)
	}
	result, err = u.Update(ctx, "", check.LatestVersion)
	if err != nil || !result.LauncherOnly {
		t.Fatalf("launcher-only repair failed: %v", err)
	}
	if after, err := winservice.LiveState(); err != nil || after != before {
		t.Fatal("repair interrupted the current Windows service")
	}
}
