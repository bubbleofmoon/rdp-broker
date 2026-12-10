//go:build windows

package securefile_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"golang.org/x/sys/windows"
)

func testShortPathNameAlias(t *testing.T, longPath string) string {
	t.Helper()
	longPtr, err := windows.UTF16PtrFromString(longPath)
	if err != nil {
		t.Fatalf("UTF16PtrFromString(%q): %v", longPath, err)
	}
	n, err := windows.GetShortPathName(longPtr, nil, 0)
	if err != nil || n == 0 {
		t.Fatalf("GetShortPathName(%q) length query: n=%d err=%v", longPath, n, err)
	}
	buf := make([]uint16, n)
	n2, err := windows.GetShortPathName(longPtr, &buf[0], n)
	if err != nil || n2 == 0 || n2 >= n {
		t.Fatalf("GetShortPathName(%q): n=%d err=%v", longPath, n2, err)
	}
	return windows.UTF16ToString(buf[:n2])
}

func assertWindows83AliasNormalized(t *testing.T, longDir, shortDir string) {
	t.Helper()

	longMissing := filepath.Join(longDir, "rdp-broker-83-missing.pem")
	shortMissing := filepath.Join(shortDir, "rdp-broker-83-missing.pem")
	canonLong, err := securefile.ResolveAliasPath(longMissing)
	if err != nil {
		t.Fatalf("ResolveAliasPath(%q): %v", longMissing, err)
	}
	canonShort, err := securefile.ResolveAliasPath(shortMissing)
	if err != nil {
		t.Fatalf("ResolveAliasPath(%q): %v", shortMissing, err)
	}
	if canonLong != canonShort {
		t.Fatalf("ResolveAliasPath mismatch: long=%q short=%q", canonLong, canonShort)
	}

	shortDotDot := shortDir + string(filepath.Separator) + "missing-sub" + string(filepath.Separator) + ".." + string(filepath.Separator) + "rdp-broker-83-missing.pem"
	canonShortDotDot, err := securefile.ResolveAliasPath(shortDotDot)
	if err != nil {
		t.Fatalf("ResolveAliasPath(%q): %v", shortDotDot, err)
	}
	if canonShortDotDot != canonLong {
		t.Fatalf("ResolveAliasPath(dotdot) mismatch: long=%q shortDotDot=%q", canonLong, canonShortDotDot)
	}

	t.Run("relative_short_cwd", func(t *testing.T) {
		t.Chdir(shortDir)
		canonRel, err := securefile.ResolveAliasPath("rdp-broker-83-missing.pem")
		if err != nil {
			t.Fatalf("ResolveAliasPath(relative): %v", err)
		}
		if canonRel != canonLong {
			t.Fatalf("ResolveAliasPath(relative) mismatch: long=%q rel=%q", canonLong, canonRel)
		}
	})
}

func TestResolveAliasPathWindows83Alias(t *testing.T) {
	t.Run("temp_subdir_83_alias", func(t *testing.T) {
		longDir := filepath.Join(t.TempDir(), "longdirectoryname_83_test")
		if err := os.Mkdir(longDir, 0o700); err != nil {
			t.Fatalf("Mkdir(%q): %v", longDir, err)
		}
		shortDir := testShortPathNameAlias(t, longDir)
		if strings.EqualFold(shortDir, longDir) {
			t.Skipf("8.3 short names not enabled on temp volume (short=%q long=%q)", shortDir, longDir)
		}
		assertWindows83AliasNormalized(t, longDir, shortDir)
	})

	t.Run("program_files_83_alias", func(t *testing.T) {
		progFiles := os.Getenv("ProgramFiles")
		if progFiles == "" {
			t.Skip("ProgramFiles env var not set")
		}
		if _, err := os.Stat(progFiles); err != nil {
			t.Skipf("ProgramFiles not accessible: %v", err)
		}
		shortDir := testShortPathNameAlias(t, progFiles)
		if strings.EqualFold(shortDir, progFiles) {
			t.Skipf("8.3 short name not present for %q", progFiles)
		}
		assertWindows83AliasNormalized(t, progFiles, shortDir)
	})
}

func TestResolveAliasPathWindowsLongPath(t *testing.T) {
	t.Parallel()

	longDir := t.TempDir()
	for len(longDir) < 280 {
		longDir = filepath.Join(longDir, "nested_long_dir_segment_1234567890")
	}
	if err := os.MkdirAll(longDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(%q): %v", longDir, err)
	}
	if len(longDir) <= 260 {
		t.Fatalf("expected longDir > 260 chars, got %d", len(longDir))
	}

	certPath := filepath.Join(longDir, "rdp-broker-long-cert.pem")
	canonCert, err := securefile.ResolveAliasPath(certPath)
	if err != nil {
		t.Fatalf("ResolveAliasPath(%q): %v", certPath, err)
	}
	if !strings.HasSuffix(canonCert, `\rdp-broker-long-cert.pem`) {
		t.Fatalf("unexpected canonical cert path %q", canonCert)
	}
	if strings.HasPrefix(canonCert, `\\?\`) {
		t.Fatalf("canonical cert path %q unexpectedly retained extended-length prefix", canonCert)
	}
	canonExtended, err := securefile.ResolveAliasPath(`\\?\` + certPath)
	if err != nil {
		t.Fatalf("ResolveAliasPath(extended %q): %v", certPath, err)
	}
	if canonExtended != canonCert {
		t.Fatalf("ResolveAliasPath(extended) mismatch: got %q, want %q", canonExtended, canonCert)
	}
}

func setDirOwnerProtectedDACLAlias(t *testing.T, dir string, ownerSID *windows.SID, accessMask windows.ACCESS_MASK) {
	t.Helper()

	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(ownerSID)

	ea := []windows.EXPLICIT_ACCESS{{
		AccessPermissions: accessMask,
		AccessMode:        windows.SET_ACCESS,
		Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(ownerSID),
		},
	}}
	dacl, err := windows.ACLFromEntries(ea, nil)
	if err != nil {
		t.Fatalf("ACLFromEntries: %v", err)
	}
	if err := windows.SetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		t.Fatalf("SetNamedSecurityInfo(%q): %v", dir, err)
	}
}

func TestResolveAliasPathWindowsTraverseOnlyDACL(t *testing.T) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid

	restrictedDir := filepath.Join(t.TempDir(), "traverse-only-dir")
	if err := os.Mkdir(restrictedDir, 0o700); err != nil {
		t.Fatalf("Mkdir(%q): %v", restrictedDir, err)
	}
	wantResolved, err := filepath.EvalSymlinks(restrictedDir)
	if err != nil {
		t.Fatalf("filepath.EvalSymlinks(%q): %v", restrictedDir, err)
	}
	shortRestrictedDir := testShortPathNameAlias(t, restrictedDir)
	t.Cleanup(func() {
		setDirOwnerProtectedDACLAlias(t, restrictedDir, ownerSID, windows.GENERIC_ALL)
	})

	const traverseOnlyMask = windows.FILE_TRAVERSE |
		windows.FILE_WRITE_DATA |
		windows.FILE_READ_ATTRIBUTES |
		windows.READ_CONTROL |
		windows.WRITE_DAC |
		windows.DELETE |
		windows.SYNCHRONIZE
	setDirOwnerProtectedDACLAlias(t, restrictedDir, ownerSID, traverseOnlyMask)

	if f, err := os.Open(restrictedDir); err == nil {
		_ = f.Close()
		t.Fatalf("expected os.Open(%q) to fail without FILE_LIST_DIRECTORY", restrictedDir)
	} else if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("expected permission error from os.Open(%q), got: %v", restrictedDir, err)
	}

	resolved, err := securefile.ResolveAliasPath(restrictedDir)
	if err != nil {
		t.Fatalf("ResolveAliasPath(%q) under traverse-only DACL: %v", restrictedDir, err)
	}
	if !strings.EqualFold(filepath.Clean(resolved), filepath.Clean(wantResolved)) {
		t.Fatalf("ResolveAliasPath(%q) = %q, want %q", restrictedDir, resolved, wantResolved)
	}
	resolvedShort, err := securefile.ResolveAliasPath(shortRestrictedDir)
	if err != nil {
		t.Fatalf("ResolveAliasPath(short %q) under traverse-only DACL: %v", shortRestrictedDir, err)
	}
	if !strings.EqualFold(filepath.Clean(resolvedShort), filepath.Clean(wantResolved)) {
		t.Fatalf("ResolveAliasPath(short %q) = %q, want %q", shortRestrictedDir, resolvedShort, wantResolved)
	}
}
