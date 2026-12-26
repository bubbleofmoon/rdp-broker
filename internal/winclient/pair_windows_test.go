package winclient

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
)

func TestWindowsSignedPairTaskCheck(t *testing.T) {
	files := os.Getenv("RDP_BROKER_PAIR_FIXTURE")
	if files == "" || runtime.GOARCH != "amd64" {
		t.Skip("requires the signed release fixture")
	}
	dir := testutil.ExecutableDir(t)
	target := filepath.Join(dir, "rdp-broker.exe")
	app, err := os.ReadFile(filepath.Join(files, "rdp-broker-windows-amd64.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteOwnerOnlyFile(target, app); err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteOwnerOnlyFile(filepath.Join(dir, ".rdp-broker.install"), []byte("rdp-broker-v1")); err != nil {
		t.Fatal(err)
	}
	u := updater.New(updater.Options{
		Role: updater.RoleBroker, CurrentVersion: "v0.7.5", TargetPath: target, CachePath: filepath.Join(dir, "cache"),
		TransportFunc: func(string) http.RoundTripper { return testutil.SignedWindowsFixture(files) },
	})
	for _, v := range []string{"v0.7.4", "dev", "v0.7.5", "v0.7.6", ""} {
		t.Run(v, func(t *testing.T) {
			service := TaskUpdater{running: &RunningTask{state: versionEndpoint(t, v)}, Updater: u}
			check, err := service.Check(t.Context(), "", true)
			if v == "" || v == "v0.7.6" {
				if err == nil {
					t.Fatal("offered an unsafe login task restart")
				}
			} else if err != nil || !check.UpdateAvailable || check.LauncherRepair != (v == "v0.7.5") {
				t.Fatalf("wrong restart consent for %q: %v", v, err)
			}
			if _, err := os.Stat(filepath.Join(dir, "rdp-broker-background.exe")); !os.IsNotExist(err) {
				t.Fatal("checking alone modified the installation")
			}
		})
	}
}

// Exercise the real scheduler only inside the disposable test account
// provisioned by scripts/test_windows_task_repair.ps1. The transport
// supplies public fixture files. Signature verification is unmodified.
func TestInstalledTaskPairUpdate(t *testing.T) {
	files := os.Getenv("RDP_BROKER_PAIR_FIXTURE")
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" ||
		os.Getenv("RDP_BROKER_TEST_SCHTASKS") != "1" || files == "" {
		t.Skip("requires the hosted login task fixture")
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "rdp-broker", "rdp-broker.exe")
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	r, err := Running(ctx, autostart.New(autostart.Options{ExecPath: target}))
	if err != nil || r == nil || r.task.PoolSize != 13 || r.task.StreamIdle.String() != "2h" {
		t.Fatal("expected a verified running test task")
	}
	service := TaskUpdater{running: r, Updater: updater.New(updater.Options{
		Role: updater.RoleBroker, CurrentVersion: "dev", TargetPath: target,
		CachePath:     filepath.Join(t.TempDir(), "cache"),
		TransportFunc: func(string) http.RoundTripper { return testutil.SignedWindowsFixture(files) },
	})}
	if result, err := service.Update(ctx, "", "v0.7.5"); err != nil || !result.Updated || result.LauncherOnly {
		t.Fatalf("task did not activate the new pair: %v", err)
	}
}
