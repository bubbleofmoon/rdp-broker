//go:build linux

package securefile

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestOwnerOnlyFilesRejectMaskedNamedPOSIXACL(t *testing.T) {
	t.Parallel()
	setfacl, err := exec.LookPath("setfacl")
	if err != nil {
		t.Skip("setfacl is unavailable")
	}
	path := filepath.Join(t.TempDir(), "secret")
	if err := WriteOwnerOnlyFile(path, []byte("test key")); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(setfacl, "-m", "u:65534:r--,m::---", path).CombinedOutput(); err != nil {
		if strings.Contains(strings.ToLower(string(out)), "not supported") {
			t.Skipf("filesystem does not support POSIX ACLs: %s", out)
		}
		t.Fatalf("setfacl: %v: %s", err, out)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("masked ACL should leave mode 0600: %v, %v", info, err)
	}
	for _, read := range []func(string, int64) ([]byte, error){ReadOwnerOnlyFile, ReadRegularWritableFileNoFollow, ReadOwnerOrRootGroupReadFile} {
		if _, err := read(path, 1024); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("read with named ACL returned %v, want ErrInsecurePermissions", err)
		}
	}
	if err := EnsureOwnerOnlyFile(path); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("EnsureOwnerOnlyFile returned %v, want ErrInsecurePermissions", err)
	}
}
