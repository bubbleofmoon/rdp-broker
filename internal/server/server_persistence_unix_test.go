//go:build !windows

package server

import (
	"os"
	"testing"
)

func assertOwnerOnlyPersistedFile(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%q): %v", path, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("%q mode = %#o, want 0600", path, perm)
	}
}

func assertReadableCertFile(t *testing.T, certPath string) {
	t.Helper()
	info, err := os.Stat(certPath)
	if err != nil {
		t.Fatalf("Stat(%q): %v", certPath, err)
	}
	if perm := info.Mode().Perm(); perm != 0o644 {
		t.Fatalf("%q mode = %#o, want 0644", certPath, perm)
	}
	data, err := os.ReadFile(certPath)
	if err != nil || len(data) == 0 {
		t.Fatalf("ReadFile(%q): len=%d err=%v", certPath, len(data), err)
	}
}
