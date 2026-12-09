//go:build !windows

package client

import (
	"os"
	"testing"
)

func assertOwnerOnlyDiagFile(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%q): %v", path, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("%q mode = %#o, want 0600", path, perm)
	}
}
