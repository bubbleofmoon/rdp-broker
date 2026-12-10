//go:build !windows && !linux

package securefile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRepairMode000OwnerOnlyFileRejectsSymlinkReplacement(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	if err := os.WriteFile(path, nil, 0); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := repairMode000OwnerOnlyFileOS(path, info); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("repair mode-000 file = %v, want ErrInsecurePermissions", err)
	}
	checkFileMode(t, path, 0)

	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := repairMode000OwnerOnlyFileOS(path, info); !errors.Is(err, ErrSymlink) {
		t.Fatalf("repair through replacement symlink = %v, want ErrSymlink", err)
	}
	checkFileMode(t, target, 0o644)
}

func checkFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != want {
		t.Fatalf("mode of %q = %#o, want %#o", path, mode, want)
	}
}
