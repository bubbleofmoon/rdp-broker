package testutil

import (
	"os"
	"runtime"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

// ExecutableDir creates a fixture directory with a trusted parent chain.
// Some Windows installations grant other accounts write access to TEMP,
// which a private leaf alone cannot fix for a registered executable.
func ExecutableDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS != "windows" {
		return dir
	}
	if safe, err := securefile.ValidateRegistrationDir(dir); err == nil {
		return safe
	}
	base, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	base, err = securefile.ValidateRegistrationDir(base)
	if err != nil {
		t.Fatal(err)
	}
	dir, err = os.MkdirTemp(base, "rdp-broker-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove executable fixture: %v", err)
		}
	})
	safe, err := securefile.EnsurePrivateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return safe
}
