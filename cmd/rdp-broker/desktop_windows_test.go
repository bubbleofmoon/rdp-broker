package main

import (
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"golang.org/x/sys/windows"
)

func TestSingleDashboardPerSession(t *testing.T) {
	name := rand.Text()
	first, err := claimDashboard(name)
	if err != nil || first == 0 {
		t.Fatal("first launch did not acquire the dashboard")
	}
	second, err := claimDashboard(name)
	if err != nil || second != 0 {
		t.Error("duplicate dashboard admitted")
	}
	if err := windows.CloseHandle(first); err != nil {
		t.Fatal(err)
	}
	again, err := claimDashboard(name)
	if err != nil || again == 0 {
		t.Fatal("duplicate launch prevented a later reopen")
	}
	windows.CloseHandle(again)
}

func TestLocalWindowsAppRequiresInstallationRecord(t *testing.T) {
	dir := filepath.Join(testutil.ExecutableDir(t), "rdp-broker")
	app := filepath.Join(dir, "rdp-broker.exe")
	if _, err := localWindowsApp(app); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing install directory should allow setup, got %v", err)
	}
	if err := securefile.WriteOwnerOnlyFile(app, []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	if _, err := localWindowsApp(app); err == nil {
		t.Fatal("unmarked executable selected")
	}
	if err := securefile.WriteOwnerOnlyFile(filepath.Join(dir, ".rdp-broker.install"), []byte("rdp-broker-v1")); err != nil {
		t.Fatal(err)
	}
	if _, err := localWindowsApp(app); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsDashboardUsesActualImage(t *testing.T) {
	const child = "RDP_BROKER_TEST_DASHBOARD_IMAGE"
	if expect := os.Getenv(child); expect != "" {
		if installedDashboard() != (expect == "installed") {
			t.Fatalf("wrong installation status for %s with argv[0]=%q", expect, os.Args[0])
		}
		return
	}
	exe, err := executablePath()
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(testutil.ExecutableDir(t), "custom installation")
	if err := securefile.WriteOwnerOnlyFile(filepath.Join(dir, ".rdp-broker.install"), []byte("rdp-broker-v1")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ file, argv, want string }{
		{"rdp-broker.exe", "rdp-broker", "installed"},
		{"download.exe", "rdp-broker.exe", "portable"},
	} {
		app := filepath.Join(dir, tc.file)
		if err := securefile.WriteOwnerOnlyFile(app, image); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), app, "-test.run=^TestWindowsDashboardUsesActualImage$", "-test.v")
		cmd.Args[0] = tc.argv
		cmd.Env = append(os.Environ(), child+"="+tc.want)
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestWindowsDashboardUsesActualImage") {
			t.Errorf("dashboard image %s: %v\n%s", tc.file, err, out)
		}
	}
}
