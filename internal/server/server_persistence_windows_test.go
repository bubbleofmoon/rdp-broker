//go:build windows

package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func assertOwnerOnlyPersistedFile(t *testing.T, path string) {
	t.Helper()
	if _, err := securefile.ReadOwnerOnlyFile(path, 1<<20); err != nil {
		t.Fatalf("securefile.ReadOwnerOnlyFile(%q): %v", path, err)
	}
}

func assertReadableCertFile(t *testing.T, certPath string) {
	t.Helper()
	data, err := os.ReadFile(certPath)
	if err != nil || len(data) == 0 {
		t.Fatalf("ReadFile(%q): len=%d err=%v", certPath, len(data), err)
	}
}

func TestServerAutoPersistAndRestartWindowsInheritedParentDACL(t *testing.T) {
	dir, _, usersSID := newParentDirWithUsersRead(t)
	certPath := filepath.Join(dir, "auto-cert.pem")
	keyPath := filepath.Join(dir, "auto-key.pem")
	replayPath := filepath.Join(dir, "replay.log")
	psk := []byte("windows-inherited-parent-psk")

	pin1 := runPersistedKnockCycle(t, certPath, keyPath, replayPath, psk, "")
	assertOwnerOnlyPersistedFile(t, keyPath)
	assertOwnerOnlyPersistedFile(t, replayPath)
	if daclContainsSID(t, keyPath, usersSID) {
		t.Fatalf("%q unexpectedly grants BUILTIN\\Users", keyPath)
	}
	if daclContainsSID(t, replayPath, usersSID) {
		t.Fatalf("%q unexpectedly grants BUILTIN\\Users", replayPath)
	}
	if !daclContainsSID(t, certPath, usersSID) {
		t.Fatalf("%q expected inherited BUILTIN\\Users read access on public cert", certPath)
	}

	_ = runPersistedKnockCycle(t, certPath, keyPath, replayPath, psk, pin1)
	assertOwnerOnlyPersistedFile(t, keyPath)
	assertOwnerOnlyPersistedFile(t, replayPath)
	if !daclContainsSID(t, certPath, usersSID) {
		t.Fatalf("%q lost inherited BUILTIN\\Users read access after restart", certPath)
	}
}
