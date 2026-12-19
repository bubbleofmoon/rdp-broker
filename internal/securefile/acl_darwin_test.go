package securefile

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func addDarwinTestACL(t *testing.T, path, entry string) {
	t.Helper()
	if out, err := exec.Command("/bin/chmod", "+a", entry, path).CombinedOutput(); err != nil {
		t.Fatalf("add ACL to %q: %v: %s", path, err, out)
	}
}

func TestDarwinSecretAccessACL(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "state")
	if err := WriteOwnerOnlyFile(target, []byte("control")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadOwnerOnlyFile(target, 64); err != nil {
		t.Fatal(err)
	}

	addDarwinTestACL(t, target, "everyone allow read")
	if _, err := ReadOwnerOnlyFile(target, 64); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("read file with an extended read grant: %v", err)
	}
	addDarwinTestACL(t, dir, "everyone allow read,file_inherit")
	fresh := filepath.Join(dir, "new-state")
	if err := WriteOwnerOnlyFile(fresh, []byte("new secret")); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("create under inherited read grant: %v", err)
	}
	if _, err := os.Stat(fresh); !os.IsNotExist(err) {
		t.Fatalf("new private file was published or could not be inspected: %v", err)
	}
	if err := WriteOwnerOnlyFile(target, []byte("replacement")); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("write under inherited read grant: %v", err)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "control" {
		t.Fatalf("existing file changed on refusal: %q, %v", got, err)
	}
}

func TestDarwinPathIntegrityACL(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "client")
	if err := os.WriteFile(target, []byte("fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	addDarwinTestACL(t, target, "everyone allow read,execute")
	if err := ValidateSafeTargetFile(target); err != nil {
		t.Fatalf("valid read/execute permissions: %v", err)
	}
	addDarwinTestACL(t, target, "everyone allow write")
	if err := ValidateSafeTargetFile(target); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("write ACL on executable: %v", err)
	}
	addDarwinTestACL(t, dir, "everyone allow delete_child")
	if _, err := ValidateExistingSafeDir(dir); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("replaceable directory entries: %v", err)
	}
}
