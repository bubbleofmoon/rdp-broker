package main

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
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
