//go:build windows

package server

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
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

func assertWindows83CertLockRejectsAlias(t *testing.T, longDir, shortDir string) {
	t.Helper()

	longCert := filepath.Join(longDir, "rdp-broker-83-cert.pem")
	shortLockKey := filepath.Join(shortDir, "rdp-broker-83-cert.pem.lock")
	if err := validateCertPairPaths(longCert, shortLockKey); err == nil {
		t.Fatalf("validateCertPairPaths(%q, %q) succeeded, want rejection for 8.3 lock alias", longCert, shortLockKey)
	}

	shortCertKey := filepath.Join(shortDir, "rdp-broker-83-cert.pem")
	if err := validateCertPairPaths(longCert, shortCertKey); err == nil {
		t.Fatalf("validateCertPairPaths(%q, %q) succeeded, want rejection for 8.3 same-file alias", longCert, shortCertKey)
	}

	t.Run("relative_short_cwd", func(t *testing.T) {
		t.Chdir(shortDir)
		if err := validateCertPairPaths(longCert, "rdp-broker-83-cert.pem"); err == nil {
			t.Fatalf("validateCertPairPaths(%q, relative 8.3 alias) succeeded, want rejection", longCert)
		}
	})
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
		assertWindows83CertLockRejectsAlias(t, longDir, shortDir)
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
		assertWindows83CertLockRejectsAlias(t, progFiles, shortDir)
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

	certPath := filepath.Join(restrictedDir, "cert.pem")
	keyPath := filepath.Join(restrictedDir, "key.pem")
	if err := validateCertPairPaths(certPath, keyPath); err != nil {
		t.Fatalf("validateCertPairPaths under traverse-only DACL: %v", err)
	}
	if err := validateCertPairPaths(certPath, filepath.Join(shortRestrictedDir, "cert.pem")); err == nil {
		t.Fatalf("validateCertPairPaths(short restricted alias) succeeded, want rejection")
	}
	if err := validateCertPairPaths(certPath, certPath+".lock"); err == nil {
		t.Fatalf("validateCertPairPaths(lock collision) unexpectedly succeeded")
	}
}

func currentProcessUserSID(t *testing.T) *windows.SID {
	t.Helper()
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	return tu.User.Sid
}

func newParentDirWithUsersRead(t *testing.T) (dir string, ownerSID, usersSID *windows.SID) {
	t.Helper()
	ownerSID = currentProcessUserSID(t)
	var err error
	usersSID, err = windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(BuiltinUsers): %v", err)
	}

	rawTemp := t.TempDir()
	baseDir, err := filepath.EvalSymlinks(rawTemp)
	if err != nil {
		t.Fatalf("EvalSymlinks(%q): %v", rawTemp, err)
	}
	dir = filepath.Join(baseDir, "parent-users-read")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("Mkdir(%q): %v", dir, err)
	}

	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(ownerSID)
	pinner.Pin(usersSID)

	ea := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(ownerSID),
			},
		},
		{
			AccessPermissions: windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(usersSID),
			},
		},
	}
	dacl, err := windows.ACLFromEntries(ea, nil)
	if err != nil {
		t.Fatalf("ACLFromEntries: %v", err)
	}
	winDir, err := securefile.ToWinLongPath(dir)
	if err != nil {
		t.Fatalf("ToWinLongPath(%q): %v", dir, err)
	}
	if err := windows.SetNamedSecurityInfo(
		winDir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		t.Fatalf("SetNamedSecurityInfo(%q): %v", dir, err)
	}
	return dir, ownerSID, usersSID
}

func assertProtectedOwnerOnlyDACL(t *testing.T, targetPath string, ownerSID *windows.SID) {
	t.Helper()
	winPath, err := securefile.ToWinLongPath(targetPath)
	if err != nil {
		t.Fatalf("ToWinLongPath(%q): %v", targetPath, err)
	}
	sd, err := windows.GetNamedSecurityInfo(
		winPath,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%q): %v", targetPath, err)
	}
	defer runtime.KeepAlive(sd)
	control, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control(%q): %v", targetPath, err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("%q DACL is not protected (control=%#x)", targetPath, control)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("sd.DACL(%q): %v", targetPath, err)
	}
	if dacl == nil || dacl.AceCount == 0 {
		t.Fatalf("%q expected non-empty DACL, got %v", targetPath, dacl)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatalf("GetAce(%q, %d): %v", targetPath, i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("%q ACE[%d] type = %#x, want ACCESS_ALLOWED_ACE_TYPE", targetPath, i, ace.Header.AceType)
		}
		if ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			t.Fatalf("%q ACE[%d] has INHERITED_ACE flag (%#x)", targetPath, i, ace.Header.AceFlags)
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !aceSID.Equals(ownerSID) {
			t.Fatalf("%q ACE[%d] SID = %s, want owner SID %s", targetPath, i, aceSID.String(), ownerSID.String())
		}
	}
}

func daclContainsSID(t *testing.T, targetPath string, wantSID *windows.SID) bool {
	t.Helper()
	winPath, err := securefile.ToWinLongPath(targetPath)
	if err != nil {
		t.Fatalf("ToWinLongPath(%q): %v", targetPath, err)
	}
	sd, err := windows.GetNamedSecurityInfo(
		winPath,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%q): %v", targetPath, err)
	}
	defer runtime.KeepAlive(sd)
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("sd.DACL(%q): dacl=%v err=%v", targetPath, dacl, err)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatalf("GetAce(%q, %d): %v", targetPath, i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if aceSID.Equals(wantSID) {
			return true
		}
	}
	return false
}

func TestAutoPersistedKeyWindowsFreshWriteProtectedOwnerOnlyDACL(t *testing.T) {
	dir, ownerSID, usersSID := newParentDirWithUsersRead(t)
	certPath := filepath.Join(dir, "auto-cert.pem")
	keyPath := filepath.Join(dir, "auto-key.pem")

	if _, err := ResolveCertPin(Config{
		PSK:          []byte("psk"),
		AutoCertFile: certPath,
		AutoKeyFile:  keyPath,
	}); err != nil {
		t.Fatalf("ResolveCertPin(auto-persist): %v", err)
	}

	assertProtectedOwnerOnlyDACL(t, keyPath, ownerSID)
	if daclContainsSID(t, keyPath, usersSID) {
		t.Fatalf("%q unexpectedly grants access to BUILTIN\\Users", keyPath)
	}
	if !daclContainsSID(t, certPath, usersSID) {
		t.Fatalf("%q expected inherited BUILTIN\\Users read access on public cert", certPath)
	}
}

func TestAutoPersistedKeyWindowsStagedAndRollbackDACL(t *testing.T) {
	t.Run("staged_temp_file_has_protected_dacl_before_replace", func(t *testing.T) {
		dir, ownerSID, usersSID := newParentDirWithUsersRead(t)
		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")

		_, der, priv, err := generateSelfSignedCert()
		if err != nil {
			t.Fatalf("generateSelfSignedCert: %v", err)
		}

		sawKeyStage := false
		if err := writeCertPairAtomicWith(certPath, keyPath, der, priv, func(tmp, dst string) error {
			if dst == keyPath {
				sawKeyStage = true
				assertProtectedOwnerOnlyDACL(t, tmp, ownerSID)
				if daclContainsSID(t, tmp, usersSID) {
					t.Fatalf("staged key temp %q grants BUILTIN\\Users access", tmp)
				}
			}
			return securefile.ReplaceFileDurable(tmp, dst)
		}); err != nil {
			t.Fatalf("writeCertPairAtomicWith: %v", err)
		}
		if !sawKeyStage {
			t.Fatal("replaceFn was never called for keyPath")
		}
		assertProtectedOwnerOnlyDACL(t, keyPath, ownerSID)
	})

	t.Run("rollback_restore_stages_and_restores_protected_owner_only_dacl", func(t *testing.T) {
		dir, ownerSID, usersSID := newParentDirWithUsersRead(t)
		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		origCert := []byte("ORIGINAL-CERT")
		origKey := []byte("ORIGINAL-KEY")
		if err := os.WriteFile(certPath, origCert, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, origKey, 0o600); err != nil {
			t.Fatal(err)
		}
		// Confirm the pre-existing key inherited BUILTIN\Users read from dir.
		if !daclContainsSID(t, keyPath, usersSID) {
			t.Fatalf("precondition failed: %q did not inherit BUILTIN\\Users", keyPath)
		}

		_, der, priv, err := generateSelfSignedCert()
		if err != nil {
			t.Fatalf("generateSelfSignedCert: %v", err)
		}

		calls := 0
		sawRestoreStage := false
		primaryErr := errors.New("simulated post-key-replace failure")
		err = writeCertPairAtomicWith(certPath, keyPath, der, priv, func(tmp, dst string) error {
			calls++
			switch calls {
			case 1:
				return securefile.ReplaceFileDurable(tmp, dst)
			case 2:
				if err := securefile.ReplaceFileDurable(tmp, dst); err != nil {
					return err
				}
				return primaryErr
			case 4:
				if dst != keyPath {
					t.Fatalf("call 4 dst = %q, want %q", dst, keyPath)
				}
				sawRestoreStage = true
				assertProtectedOwnerOnlyDACL(t, tmp, ownerSID)
				if daclContainsSID(t, tmp, usersSID) {
					t.Fatalf("rollback restore temp %q grants BUILTIN\\Users access", tmp)
				}
				return securefile.ReplaceFileDurable(tmp, dst)
			default:
				return securefile.ReplaceFileDurable(tmp, dst)
			}
		})
		if !errors.Is(err, primaryErr) {
			t.Fatalf("err = %v, want %v", err, primaryErr)
		}
		if !sawRestoreStage {
			t.Fatal("rollback did not stage restore temp for keyPath")
		}
		gotCert, err := os.ReadFile(certPath)
		if err != nil {
			t.Fatal(err)
		}
		gotKey, err := os.ReadFile(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotCert, origCert) || !bytes.Equal(gotKey, origKey) {
			t.Fatalf("restored bytes mismatch: cert=%q key=%q", gotCert, gotKey)
		}
		assertProtectedOwnerOnlyDACL(t, keyPath, ownerSID)
		if daclContainsSID(t, keyPath, usersSID) {
			t.Fatalf("restored %q unexpectedly grants BUILTIN\\Users access", keyPath)
		}
	})
}

func writeTestCertPairPEM(t *testing.T, certPath, keyPath string) proto.CertPin {
	t.Helper()
	_, der, priv, err := generateSelfSignedCert()
	if err != nil {
		t.Fatalf("generateSelfSignedCert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("WriteFile(%q): %v", certPath, err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("WriteFile(%q): %v", keyPath, err)
	}
	return proto.CertPinFromDER(der)
}

func TestAutoPersistedKeyWindowsStartupRestrictsExistingBroadDACL(t *testing.T) {
	t.Run("inherited_dacl", func(t *testing.T) {
		dir, ownerSID, usersSID := newParentDirWithUsersRead(t)
		certPath := filepath.Join(dir, "auto-cert.pem")
		keyPath := filepath.Join(dir, "auto-key.pem")
		wantPin := writeTestCertPairPEM(t, certPath, keyPath)

		if !daclContainsSID(t, keyPath, usersSID) {
			t.Fatalf("precondition failed: %q did not inherit BUILTIN\\Users", keyPath)
		}

		gotPin, err := ResolveCertPin(Config{
			PSK:          []byte("psk"),
			AutoCertFile: certPath,
			AutoKeyFile:  keyPath,
		})
		if err != nil {
			t.Fatalf("ResolveCertPin(existing inherited key): %v", err)
		}
		if gotPin != wantPin {
			t.Fatalf("pin = %s, want %s", gotPin, wantPin)
		}
		assertProtectedOwnerOnlyDACL(t, keyPath, ownerSID)
		if daclContainsSID(t, keyPath, usersSID) {
			t.Fatalf("%q still grants BUILTIN\\Users access after startup", keyPath)
		}
	})

	t.Run("explicit_protected_broad_dacl", func(t *testing.T) {
		dir, ownerSID, usersSID := newParentDirWithUsersRead(t)
		certPath := filepath.Join(dir, "auto-cert.pem")
		keyPath := filepath.Join(dir, "auto-key.pem")
		wantPin := writeTestCertPairPEM(t, certPath, keyPath)

		var pinner runtime.Pinner
		defer pinner.Unpin()
		pinner.Pin(ownerSID)
		pinner.Pin(usersSID)
		ea := []windows.EXPLICIT_ACCESS{
			{
				AccessPermissions: windows.GENERIC_ALL,
				AccessMode:        windows.SET_ACCESS,
				Inheritance:       windows.NO_INHERITANCE,
				Trustee: windows.TRUSTEE{
					TrusteeForm:  windows.TRUSTEE_IS_SID,
					TrusteeType:  windows.TRUSTEE_IS_USER,
					TrusteeValue: windows.TrusteeValueFromSID(ownerSID),
				},
			},
			{
				AccessPermissions: windows.FILE_GENERIC_READ,
				AccessMode:        windows.SET_ACCESS,
				Inheritance:       windows.NO_INHERITANCE,
				Trustee: windows.TRUSTEE{
					TrusteeForm:  windows.TRUSTEE_IS_SID,
					TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
					TrusteeValue: windows.TrusteeValueFromSID(usersSID),
				},
			},
		}
		dacl, err := windows.ACLFromEntries(ea, nil)
		if err != nil {
			t.Fatalf("ACLFromEntries: %v", err)
		}
		winKey, err := securefile.ToWinLongPath(keyPath)
		if err != nil {
			t.Fatalf("ToWinLongPath(%q): %v", keyPath, err)
		}
		if err := windows.SetNamedSecurityInfo(
			winKey,
			windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			nil,
			nil,
			dacl,
			nil,
		); err != nil {
			t.Fatalf("SetNamedSecurityInfo(%q): %v", keyPath, err)
		}

		gotPin, err := ResolveCertPin(Config{
			PSK:          []byte("psk"),
			AutoCertFile: certPath,
			AutoKeyFile:  keyPath,
		})
		if err != nil {
			t.Fatalf("ResolveCertPin(existing explicit broad key): %v", err)
		}
		if gotPin != wantPin {
			t.Fatalf("pin = %s, want %s", gotPin, wantPin)
		}
		assertProtectedOwnerOnlyDACL(t, keyPath, ownerSID)
		if daclContainsSID(t, keyPath, usersSID) {
			t.Fatalf("%q still grants BUILTIN\\Users access after startup", keyPath)
		}
	})

	t.Run("non_owner_only_dacl_without_owner_ace", func(t *testing.T) {
		dir, ownerSID, usersSID := newParentDirWithUsersRead(t)
		certPath := filepath.Join(dir, "auto-cert.pem")
		keyPath := filepath.Join(dir, "auto-key.pem")
		wantPin := writeTestCertPairPEM(t, certPath, keyPath)

		var pinner runtime.Pinner
		defer pinner.Unpin()
		pinner.Pin(usersSID)
		ea := []windows.EXPLICIT_ACCESS{{
			AccessPermissions: windows.FILE_GENERIC_READ,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(usersSID),
			},
		}}
		dacl, err := windows.ACLFromEntries(ea, nil)
		if err != nil {
			t.Fatalf("ACLFromEntries: %v", err)
		}
		winKey, err := securefile.ToWinLongPath(keyPath)
		if err != nil {
			t.Fatalf("ToWinLongPath(%q): %v", keyPath, err)
		}
		if err := windows.SetNamedSecurityInfo(
			winKey,
			windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			nil,
			nil,
			dacl,
			nil,
		); err != nil {
			t.Fatalf("SetNamedSecurityInfo(%q): %v", keyPath, err)
		}

		gotPin, err := ResolveCertPin(Config{
			PSK:          []byte("psk"),
			AutoCertFile: certPath,
			AutoKeyFile:  keyPath,
		})
		if err != nil {
			t.Fatalf("ResolveCertPin(non-owner DACL): %v", err)
		}
		if gotPin != wantPin {
			t.Fatalf("pin = %s, want %s", gotPin, wantPin)
		}
		assertProtectedOwnerOnlyDACL(t, keyPath, ownerSID)
		if daclContainsSID(t, keyPath, usersSID) {
			t.Fatalf("%q still grants BUILTIN\\Users access after startup", keyPath)
		}
	})
}

func TestAutoPersistedKeyWindowsRejectsSymlinkAndNonOwner(t *testing.T) {
	t.Run("rejects_symlinked_key_without_mutating_target", func(t *testing.T) {
		dir, _, usersSID := newParentDirWithUsersRead(t)
		certPath := filepath.Join(dir, "auto-cert.pem")
		victimKey := filepath.Join(dir, "victim-key.pem")
		writeTestCertPairPEM(t, certPath, victimKey)

		if !daclContainsSID(t, victimKey, usersSID) {
			t.Fatalf("precondition failed: %q did not inherit BUILTIN\\Users", victimKey)
		}

		symKey := filepath.Join(dir, "auto-key.pem")
		if err := os.Symlink(victimKey, symKey); err != nil {
			t.Skipf("os.Symlink unavailable: %v", err)
		}

		_, err := ResolveCertPin(Config{
			PSK:          []byte("psk"),
			AutoCertFile: certPath,
			AutoKeyFile:  symKey,
		})
		if !errors.Is(err, securefile.ErrSymlink) {
			t.Fatalf("ResolveCertPin(symlinked key) err = %v, want securefile.ErrSymlink", err)
		}
		if !daclContainsSID(t, victimKey, usersSID) {
			t.Fatalf("victim key %q DACL was mutated through symlink", victimKey)
		}
	})

	t.Run("rejects_non_owner_file_owner_if_assignable", func(t *testing.T) {
		dir, _, usersSID := newParentDirWithUsersRead(t)
		certPath := filepath.Join(dir, "auto-cert.pem")
		keyPath := filepath.Join(dir, "auto-key.pem")
		writeTestCertPairPEM(t, certPath, keyPath)

		winKey, err := securefile.ToWinLongPath(keyPath)
		if err != nil {
			t.Fatalf("ToWinLongPath(%q): %v", keyPath, err)
		}
		if err := windows.SetNamedSecurityInfo(
			winKey,
			windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION,
			usersSID,
			nil,
			nil,
			nil,
		); err != nil {
			t.Skipf("cannot assign non-owner SID on unprivileged runner: %v", err)
		}

		_, err = ResolveCertPin(Config{
			PSK:          []byte("psk"),
			AutoCertFile: certPath,
			AutoKeyFile:  keyPath,
		})
		if !errors.Is(err, securefile.ErrInsecurePermissions) {
			t.Fatalf("ResolveCertPin(non-owner file owner) err = %v, want securefile.ErrInsecurePermissions", err)
		}
	})
}

func TestOperatorSuppliedKeyWindowsDACLUntouched(t *testing.T) {
	// 1. Key inheriting BUILTIN\Users:(R) must be rejected without mutating its DACL.
	dir, _, usersSID := newParentDirWithUsersRead(t)
	certPath := filepath.Join(dir, "operator-cert.pem")
	keyPath := filepath.Join(dir, "operator-key.pem")
	wantPin := writeTestCertPairPEM(t, certPath, keyPath)

	if !daclContainsSID(t, keyPath, usersSID) {
		t.Fatalf("precondition failed: %q did not inherit BUILTIN\\Users", keyPath)
	}
	if _, err := ResolveCertPin(Config{
		PSK:      []byte("psk"),
		CertFile: certPath,
		KeyFile:  keyPath,
	}); !errors.Is(err, securefile.ErrInsecurePermissions) {
		t.Fatalf("ResolveCertPin(operator key with BUILTIN\\Users:(R)) err = %v, want ErrInsecurePermissions", err)
	}
	if !daclContainsSID(t, keyPath, usersSID) {
		t.Fatalf("rejected operator key %q had its BUILTIN\\Users ACE removed", keyPath)
	}

	// 2. Operator key with a safe unprotected DACL (current user + SYSTEM + Administrators,
	// no broad SIDs) must succeed and preserve SE_DACL_PROTECTED == 0 untouched.
	safeDir := t.TempDir()
	ownerSID := currentProcessUserSID(t)
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	setDirOwnerProtectedDACL(t, safeDir, ownerSID, windows.GENERIC_ALL)
	ea := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(ownerSID),
			},
		},
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(systemSID),
			},
		},
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_ALIAS,
				TrusteeValue: windows.TrusteeValueFromSID(adminsSID),
			},
		},
	}
	dirDACL, err := windows.ACLFromEntries(ea, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(safeDir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dirDACL, nil); err != nil {
		t.Fatal(err)
	}
	safeCert := filepath.Join(safeDir, "safe-cert.pem")
	safeKey := filepath.Join(safeDir, "safe-key.pem")
	wantSafePin := writeTestCertPairPEM(t, safeCert, safeKey)
	_ = wantPin

	gotPin, err := ResolveCertPin(Config{
		PSK:      []byte("psk"),
		CertFile: safeCert,
		KeyFile:  safeKey,
	})
	if err != nil {
		t.Fatalf("ResolveCertPin(safe unprotected operator key): %v", err)
	}
	if gotPin != wantSafePin {
		t.Fatalf("pin = %s, want %s", gotPin, wantSafePin)
	}
	winKey, err := securefile.ToWinLongPath(safeKey)
	if err != nil {
		t.Fatalf("ToWinLongPath(%q): %v", safeKey, err)
	}
	sd, err := windows.GetNamedSecurityInfo(winKey, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%q): %v", safeKey, err)
	}
	defer runtime.KeepAlive(sd)
	control, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control(%q): %v", safeKey, err)
	}
	if control&windows.SE_DACL_PROTECTED != 0 {
		t.Fatalf("operator-supplied key %q unexpectedly had SE_DACL_PROTECTED set (control=%#x)", safeKey, control)
	}

	// 3. Explicit key inheriting a non-broad write ACE in %TEMP% must be rejected (no temp exemption for keys).
	extraSID, err := windows.StringToSid("S-1-5-21-999999999-888888888-777777777-1234")
	if err != nil {
		t.Fatal(err)
	}
	tempParent := t.TempDir()
	tempEA := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(ownerSID),
			},
		},
		{
			AccessPermissions: windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE | windows.DELETE,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(extraSID),
			},
		},
	}
	tempParentDACL, err := windows.ACLFromEntries(tempEA, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(tempParent, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, tempParentDACL, nil); err != nil {
		t.Fatalf("SetNamedSecurityInfo(%q): %v", tempParent, err)
	}
	tempWriteCert := filepath.Join(tempParent, "temp-write-cert.pem")
	tempInheritKey := filepath.Join(tempParent, "inherited-key.pem")
	_ = writeTestCertPairPEM(t, tempWriteCert, tempInheritKey)
	if _, err := ResolveCertPin(Config{
		PSK:      []byte("psk"),
		CertFile: tempWriteCert,
		KeyFile:  tempInheritKey,
	}); !errors.Is(err, securefile.ErrInsecurePermissions) {
		t.Fatalf("ResolveCertPin(key with inherited write ACE in %%TEMP%%) err = %v, want ErrInsecurePermissions", err)
	}
}
