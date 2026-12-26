package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
	"github.com/bubbleofmoon/rdp-broker/internal/winclient"
	"github.com/bubbleofmoon/rdp-broker/internal/winservice"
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
	if v, active, err := winclient.ServiceVersion(ctx); err != nil || !active || v != version.Version {
		t.Fatal("expected a running service matching the test app")
	}
	opts := updater.Options{
		Role: updater.RoleBroker, CurrentVersion: version.Version, CachePath: filepath.Join(t.TempDir(), "cache"),
		TransportFunc: func(string) http.RoundTripper { return testutil.SignedWindowsFixture(files) },
	}
	u := windowsUpdater{updater.New(opts)}
	result, err := u.Update(ctx, "", "v0.7.5")
	if err != nil || !result.Updated || result.LauncherOnly {
		t.Fatalf("service update failed: %v", err)
	}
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
