//go:build windows

package server

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func testShortPathName(t *testing.T, longPath string) string {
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
	canonLong, err := resolveCertAliasPath(longMissing)
	if err != nil {
		t.Fatalf("resolveCertAliasPath(%q): %v", longMissing, err)
	}
	canonShort, err := resolveCertAliasPath(shortMissing)
	if err != nil {
		t.Fatalf("resolveCertAliasPath(%q): %v", shortMissing, err)
	}
	if canonLong != canonShort {
		t.Fatalf("resolveCertAliasPath mismatch: long=%q short=%q", canonLong, canonShort)
	}

	shortDotDot := shortDir + string(filepath.Separator) + "missing-sub" + string(filepath.Separator) + ".." + string(filepath.Separator) + "rdp-broker-83-missing.pem"
	canonShortDotDot, err := resolveCertAliasPath(shortDotDot)
	if err != nil {
		t.Fatalf("resolveCertAliasPath(%q): %v", shortDotDot, err)
	}
	if canonShortDotDot != canonLong {
		t.Fatalf("resolveCertAliasPath(dotdot) mismatch: long=%q shortDotDot=%q", canonLong, canonShortDotDot)
	}

	t.Run("relative_short_cwd", func(t *testing.T) {
		t.Chdir(shortDir)
		canonRel, err := resolveCertAliasPath("rdp-broker-83-missing.pem")
		if err != nil {
			t.Fatalf("resolveCertAliasPath(relative): %v", err)
		}
		if canonRel != canonLong {
			t.Fatalf("resolveCertAliasPath(relative) mismatch: long=%q rel=%q", canonLong, canonRel)
		}
	})

	longCert := filepath.Join(longDir, "rdp-broker-83-cert.pem")
	shortLockKey := filepath.Join(shortDir, "rdp-broker-83-cert.pem.lock")
	if err := validateCertPairPaths(longCert, shortLockKey); err == nil {
		t.Fatalf("validateCertPairPaths(%q, %q) succeeded, want rejection for 8.3 lock alias", longCert, shortLockKey)
	}

	shortCertKey := filepath.Join(shortDir, "rdp-broker-83-cert.pem")
	if err := validateCertPairPaths(longCert, shortCertKey); err == nil {
		t.Fatalf("validateCertPairPaths(%q, %q) succeeded, want rejection for 8.3 same-file alias", longCert, shortCertKey)
	}
}

func TestValidateCertPairPathsWindows83Alias(t *testing.T) {
	t.Run("temp_subdir_83_alias", func(t *testing.T) {
		longDir := filepath.Join(t.TempDir(), "longdirectoryname_83_test")
		if err := os.Mkdir(longDir, 0o700); err != nil {
			t.Fatalf("Mkdir(%q): %v", longDir, err)
		}
		shortDir := testShortPathName(t, longDir)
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
		shortDir := testShortPathName(t, progFiles)
		if strings.EqualFold(shortDir, progFiles) {
			t.Skipf("8.3 short name not present for %q", progFiles)
		}
		assertWindows83AliasNormalized(t, progFiles, shortDir)
	})
}

func TestValidateCertPairPathsWindowsLongPath(t *testing.T) {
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
	keyPath := filepath.Join(longDir, "rdp-broker-long-key.pem")

	canonCert, err := resolveCertAliasPath(certPath)
	if err != nil {
		t.Fatalf("resolveCertAliasPath(%q): %v", certPath, err)
	}
	if !strings.HasSuffix(canonCert, `\rdp-broker-long-cert.pem`) {
		t.Fatalf("unexpected canonical cert path %q", canonCert)
	}
	if strings.HasPrefix(canonCert, `\\?\`) {
		t.Fatalf("canonical cert path %q unexpectedly retained extended-length prefix", canonCert)
	}
	canonExtended, err := resolveCertAliasPath(`\\?\` + certPath)
	if err != nil {
		t.Fatalf("resolveCertAliasPath(extended %q): %v", certPath, err)
	}
	if canonExtended != canonCert {
		t.Fatalf("resolveCertAliasPath(extended) mismatch: got %q, want %q", canonExtended, canonCert)
	}

	if err := validateCertPairPaths(certPath, keyPath); err != nil {
		t.Fatalf("validateCertPairPaths(missing long paths): %v", err)
	}
	if err := validateCertPairPaths(certPath, certPath+".lock"); err == nil {
		t.Fatalf("validateCertPairPaths(long lock alias) succeeded, want error")
	}

	_, pin1, err := loadOrPersistCert(certPath, keyPath)
	if err != nil {
		t.Fatalf("loadOrPersistCert(missing long paths): %v", err)
	}
	if err := validateCertPairPaths(certPath, keyPath); err != nil {
		t.Fatalf("validateCertPairPaths(existing long paths): %v", err)
	}
	_, pin2, err := loadOrPersistCert(certPath, keyPath)
	if err != nil {
		t.Fatalf("loadOrPersistCert(existing long paths): %v", err)
	}
	if pin1 != pin2 {
		t.Fatalf("pin mismatch across reload: %s != %s", pin1, pin2)
	}
}

func setDirOwnerProtectedDACL(t *testing.T, dir string, ownerSID *windows.SID, accessMask windows.ACCESS_MASK) {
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

func TestValidateCertPairPathsWindowsRestrictedDirDACL(t *testing.T) {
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
	shortRestrictedDir := testShortPathName(t, restrictedDir)
	t.Cleanup(func() {
		setDirOwnerProtectedDACL(t, restrictedDir, ownerSID, windows.GENERIC_ALL)
	})

	// Grant traverse + file creation (FILE_WRITE_DATA / FILE_ADD_FILE) + metadata/DACL
	// control, explicitly omitting FILE_LIST_DIRECTORY (FILE_READ_DATA) / GENERIC_READ.
	const traverseOnlyMask = windows.FILE_TRAVERSE |
		windows.FILE_WRITE_DATA |
		windows.FILE_READ_ATTRIBUTES |
		windows.READ_CONTROL |
		windows.WRITE_DAC |
		windows.DELETE |
		windows.SYNCHRONIZE
	setDirOwnerProtectedDACL(t, restrictedDir, ownerSID, traverseOnlyMask)

	if f, err := os.Open(restrictedDir); err == nil {
		_ = f.Close()
		t.Fatalf("expected os.Open(%q) to fail without FILE_LIST_DIRECTORY", restrictedDir)
	} else if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("expected permission error from os.Open(%q), got: %v", restrictedDir, err)
	}

	resolved, err := evalExistingPrefix(restrictedDir)
	if err != nil {
		t.Fatalf("evalExistingPrefix(%q) under traverse-only DACL: %v", restrictedDir, err)
	}
	if !strings.EqualFold(filepath.Clean(resolved), filepath.Clean(wantResolved)) {
		t.Fatalf("evalExistingPrefix(%q) = %q, want %q", restrictedDir, resolved, wantResolved)
	}
	resolvedShort, err := evalExistingPrefix(shortRestrictedDir)
	if err != nil {
		t.Fatalf("evalExistingPrefix(short %q) under traverse-only DACL: %v", shortRestrictedDir, err)
	}
	if !strings.EqualFold(filepath.Clean(resolvedShort), filepath.Clean(wantResolved)) {
		t.Fatalf("evalExistingPrefix(short %q) = %q, want %q", shortRestrictedDir, resolvedShort, wantResolved)
	}

	certPath := filepath.Join(restrictedDir, "cert.pem")
	keyPath := filepath.Join(restrictedDir, "key.pem")
	if err := validateCertPairPaths(certPath, keyPath); err != nil {
		t.Fatalf("validateCertPairPaths under traverse-only DACL: %v", err)
	}
	if err := validateCertPairPaths(certPath, certPath+".lock"); err == nil {
		t.Fatalf("validateCertPairPaths(lock collision) unexpectedly succeeded")
	}
}
