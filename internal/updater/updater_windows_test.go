//go:build windows

package updater

import (
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func assertOwnerOnlyCacheFile(t *testing.T, path string) {
	t.Helper()
	if _, err := securefile.ReadOwnerOnlyFile(path, 1<<20); err != nil {
		t.Fatalf("securefile.ReadOwnerOnlyFile(%q): %v", path, err)
	}
}
