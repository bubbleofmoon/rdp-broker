//go:build windows

package securefile_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"golang.org/x/sys/windows"
)

func TestRejectsIntermediateJunctionAndWritableParent(t *testing.T) {
	base := testutil.ExecutableDir(t)
	realDir := filepath.Join(base, "real")
	if _, err := securefile.EnsurePrivateDir(realDir); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(realDir, "secret.dat")
	if err := securefile.WriteOwnerOnlyFile(secretFile, []byte("top-secret")); err != nil {
		t.Fatal(err)
	}

	untrustedParent := filepath.Join(base, "everyone-writable")
	if err := os.Mkdir(untrustedParent, 0o700); err != nil {
		t.Fatal(err)
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	everyoneSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatal(err)
	}
	setTestCustomDirDACL(t, untrustedParent, tu.User.Sid, everyoneSID, windows.GENERIC_ALL)

	juncPath := filepath.Join(untrustedParent, "junc")
	cmd := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", juncPath, realDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, out)
	}

	if f, err := securefile.OpenOwnerOnlyAppendFile(filepath.Join(juncPath, "created.log")); err == nil {
		_ = f.Close()
		t.Fatal("OpenOwnerOnlyAppendFile accepted path through junction in writable parent")
	}
	if _, err := securefile.ReadOwnerOnlyFile(filepath.Join(juncPath, "secret.dat"), 1024); err == nil {
		t.Fatal("ReadOwnerOnlyFile accepted path through junction in writable parent")
	}
	if err := securefile.ValidateSafeTargetFile(filepath.Join(juncPath, "secret.dat")); err == nil {
		t.Fatal("ValidateSafeTargetFile accepted path through junction in writable parent")
	}
	if err := securefile.ValidateSafeTargetFile(filepath.Join(untrustedParent, "missing.dat")); err == nil {
		t.Fatal("ValidateSafeTargetFile accepted missing leaf inside untrusted writable parent")
	}
}
