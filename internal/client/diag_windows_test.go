//go:build windows

package client

import (
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func assertOwnerOnlyDiagFile(t *testing.T, path string) {
	t.Helper()
	if _, err := securefile.ReadOwnerOnlyFile(path, 1<<20); err != nil {
		t.Fatalf("securefile.ReadOwnerOnlyFile(%q): %v", path, err)
	}
}
