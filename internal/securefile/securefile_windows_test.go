//go:build windows

package securefile_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"golang.org/x/sys/windows"
)

func TestToWinLongPath(t *testing.T) {
	t.Run("short_local_path", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "short.dat")
		got, err := securefile.ToWinLongPath(p)
		if err != nil {
			t.Fatalf("ToWinLongPath(%q): %v", p, err)
		}
		if len(got) < 248 && strings.HasPrefix(got, `\\?\`) {
			t.Fatalf("short path got unexpected long prefix: %q", got)
		}
		if !filepath.IsAbs(got) {
			t.Fatalf("expected absolute path, got %q", got)
		}
	})

	t.Run("long_local_path_gets_extended_prefix", func(t *testing.T) {
		longLocal := `C:\` + strings.Repeat("segment\\", 35) + "file.dat"
		got, err := securefile.ToWinLongPath(longLocal)
		if err != nil {
			t.Fatalf("ToWinLongPath(%q): %v", longLocal, err)
		}
		want := `\\?\` + filepath.Clean(longLocal)
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("long_unc_path_gets_unc_extended_prefix", func(t *testing.T) {
		longUNC := `\\server\share\` + strings.Repeat("segment\\", 35) + "file.dat"
		got, err := securefile.ToWinLongPath(longUNC)
		if err != nil {
			t.Fatalf("ToWinLongPath(%q): %v", longUNC, err)
		}
		want := `\\?\UNC\server\share\` + strings.Repeat("segment\\", 35) + "file.dat"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("already_extended_path_preserved", func(t *testing.T) {
		ext := `\\?\C:\already\extended\path.dat`
		got, err := securefile.ToWinLongPath(ext)
		if err != nil {
			t.Fatalf("ToWinLongPath(%q): %v", ext, err)
		}
		if got != ext {
			t.Fatalf("got %q, want %q", got, ext)
		}
	})
}

func TestResolveAliasPathStripsExtendedDrivePrefix(t *testing.T) {
	dir := t.TempDir()
	longDir := `\\?\` + dir
	got, err := securefile.ResolveAliasPath(longDir)
	if err != nil {
		t.Fatalf("ResolveAliasPath(%q): %v", longDir, err)
	}
	want, err := securefile.ResolveAliasPath(dir)
	if err != nil {
		t.Fatalf("ResolveAliasPath(%q): %v", dir, err)
	}
	if got != want || strings.HasPrefix(got, `\\?\`) {
		t.Fatalf("ResolveAliasPath(%q) = %q, want %q without extended prefix", longDir, got, want)
	}
}

func TestAcquireFileLockWindowsLongPath(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	seg := strings.Repeat("a", 60)
	for len(dir) < 260 {
		dir = filepath.Join(dir, seg)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll(%d chars): %v", len(dir), err)
	}
	lockPath := filepath.Join(dir, "cert.pem.lock")
	if len(lockPath) < 260 {
		t.Fatalf("lockPath length = %d, want >= 260", len(lockPath))
	}

	lock, err := securefile.AcquireFileLock(lockPath)
	if err != nil {
		t.Fatalf("AcquireFileLock(%d chars): %v", len(lockPath), err)
	}
	t.Cleanup(func() { _ = lock.Release() })

	if _, err := securefile.AcquireFileLock(lockPath); !errors.Is(err, securefile.ErrLockContention) {
		t.Fatalf("second AcquireFileLock(%d chars) = %v, want ErrLockContention", len(lockPath), err)
	}
	if err := lock.Release(); err != nil {
		t.Fatalf("Release(%d chars): %v", len(lockPath), err)
	}
	if _, err := os.Stat(lockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock file still exists after Release: err=%v", err)
	}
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
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !aceSID.Equals(ownerSID) {
			t.Fatalf("%q ACE[%d] SID = %s, want owner SID %s", targetPath, i, aceSID.String(), ownerSID.String())
		}
	}
}

func setTestCustomDirDACL(t *testing.T, dir string, ownerSID, otherSID *windows.SID, otherMask windows.ACCESS_MASK) {
	t.Helper()

	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(ownerSID)
	pinner.Pin(otherSID)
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
			AccessPermissions: otherMask,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(otherSID),
			},
		},
	}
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
		t.Fatalf("SetNamedSecurityInfo: %v", err)
	}
}

func daclContainsSID(t *testing.T, targetPath string, wantSID *windows.SID) bool {
	t.Helper()
	winPath, err := securefile.ToWinLongPath(targetPath)
	if err != nil {
		t.Fatalf("ToWinLongPath(%q): %v", targetPath, err)
	}
	sd, err := windows.GetNamedSecurityInfo(winPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%q): %v", targetPath, err)
	}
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

func setDirDACLWithoutPropagation(t *testing.T, dir string, ownerSID, otherSID *windows.SID, otherMask windows.ACCESS_MASK) {
	t.Helper()
	setDirDACLExtraWithoutPropagation(t, dir, ownerSID, []struct {
		sid         *windows.SID
		mask        windows.ACCESS_MASK
		inheritance uint32
	}{
		{
			sid:         otherSID,
			mask:        otherMask,
			inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		},
	})
}

func setDirDACLExtraWithoutPropagation(t *testing.T, dir string, ownerSID *windows.SID, extras []struct {
	sid         *windows.SID
	mask        windows.ACCESS_MASK
	inheritance uint32
}) {
	t.Helper()

	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(ownerSID)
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
	}
	for _, ex := range extras {
		pinner.Pin(ex.sid)
		ea = append(ea, windows.EXPLICIT_ACCESS{
			AccessPermissions: ex.mask,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       ex.inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(ex.sid),
			},
		})
	}
	dacl, err := windows.ACLFromEntries(ea, nil)
	if err != nil {
		t.Fatalf("ACLFromEntries: %v", err)
	}
	dirPtr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(
		dirPtr,
		windows.WRITE_DAC|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		t.Fatalf("CreateFile(%q): %v", dir, err)
	}
	defer windows.CloseHandle(h)
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		t.Fatalf("NewSecurityDescriptor: %v", err)
	}
	if err := sd.SetDACL(dacl, true, false); err != nil {
		t.Fatalf("SetDACL: %v", err)
	}
	if err := windows.SetKernelObjectSecurity(h, windows.DACL_SECURITY_INFORMATION, sd); err != nil {
		t.Fatalf("SetKernelObjectSecurity(%q): %v", dir, err)
	}
}

func TestEnsurePrivateDirRejectsUnsafeExistingCustomParentDirWithoutMutatingDACL(t *testing.T) {
	t.Parallel()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid

	everyoneSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Everyone): %v", err)
	}

	customDir := filepath.Join(t.TempDir(), "existing-unsafe-custom-dir")
	if err := os.MkdirAll(customDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	setTestCustomDirDACL(t, customDir, ownerSID, everyoneSID, windows.GENERIC_ALL)

	if _, err := securefile.EnsurePrivateDir(customDir); err == nil {
		t.Fatal("expected EnsurePrivateDir to reject unsafe existing custom parent dir")
	}
	if !daclContainsSID(t, customDir, everyoneSID) {
		t.Fatal("existing unsafe custom dir DACL was mutated despite rejection")
	}

	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Users): %v", err)
	}
	usersDir := filepath.Join(t.TempDir(), "existing-users-write-dir")
	if err := os.MkdirAll(usersDir, 0o755); err != nil {
		t.Fatalf("MkdirAll(users): %v", err)
	}
	setTestCustomDirDACL(t, usersDir, ownerSID, usersSID, windows.FILE_WRITE_DATA)
	if _, err := securefile.EnsurePrivateDir(usersDir); err == nil {
		t.Fatal("expected EnsurePrivateDir to reject existing dir granting Users write access")
	}
	if !daclContainsSID(t, usersDir, usersSID) {
		t.Fatal("existing Users-writable dir DACL was mutated despite rejection")
	}
}

func TestEnsurePrivateDirPreservesSafeExistingCustomParentDirDACL(t *testing.T) {
	t.Parallel()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid

	everyoneSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Everyone): %v", err)
	}

	customDir := filepath.Join(t.TempDir(), "existing-safe-custom-dir")
	if err := os.MkdirAll(customDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	setTestCustomDirDACL(t, customDir, ownerSID, everyoneSID, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_EXECUTE)

	if _, err := securefile.EnsurePrivateDir(customDir); err != nil {
		t.Fatalf("EnsurePrivateDir(safe existing custom dir): %v", err)
	}
	if !daclContainsSID(t, customDir, everyoneSID) {
		t.Fatal("existing safe custom dir DACL was unexpectedly overwritten")
	}
}

func TestEnsurePrivateDirRejectsUnsafeWindowsAncestorDirWithoutMutatingDACL(t *testing.T) {
	t.Parallel()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid

	everyoneSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Everyone): %v", err)
	}

	unsafeAncestor := filepath.Join(t.TempDir(), "unsafe-ancestor")
	if err := os.MkdirAll(unsafeAncestor, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	setTestCustomDirDACL(t, unsafeAncestor, ownerSID, everyoneSID, windows.FILE_WRITE_DATA)

	childDir := filepath.Join(unsafeAncestor, "nested", "rdp-broker")
	if _, err := securefile.EnsurePrivateDir(childDir); err == nil {
		t.Fatal("expected EnsurePrivateDir under unsafe Windows ancestor dir to fail")
	}
	if _, statErr := os.Lstat(filepath.Join(unsafeAncestor, "nested")); !os.IsNotExist(statErr) {
		t.Fatalf("unsafe ancestor allowed creating nested dir (statErr=%v)", statErr)
	}
	if !daclContainsSID(t, unsafeAncestor, everyoneSID) {
		t.Fatal("unsafe ancestor DACL was mutated despite rejection")
	}
}

func TestEnsurePrivateDirWindowsTempExcessMaskRejected(t *testing.T) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid

	rdpUsersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinRemoteDesktopUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(RemoteDesktopUsers): %v", err)
	}
	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Users): %v", err)
	}

	fakeTemp, err := os.MkdirTemp("", "rdp-broker-faketemp-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(fakeTemp) })
	setTestCustomDirDACL(t, fakeTemp, ownerSID, rdpUsersSID, windows.FILE_WRITE_DATA|windows.DELETE|windows.SYNCHRONIZE)
	excessSub := filepath.Join(fakeTemp, "excess-sub")
	if err := os.Mkdir(excessSub, 0o700); err != nil {
		t.Fatal(err)
	}
	setDirDACLWithoutPropagation(t, fakeTemp, ownerSID, rdpUsersSID, windows.FILE_WRITE_DATA|windows.SYNCHRONIZE)
	safeSub := filepath.Join(fakeTemp, "safe-sub")
	if err := os.Mkdir(safeSub, 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TMP", fakeTemp)
	t.Setenv("TEMP", fakeTemp)

	if _, err := securefile.EnsurePrivateDir(safeSub); err != nil {
		t.Fatalf("EnsurePrivateDir(safe inherited temp mask): %v", err)
	}
	if _, err := securefile.EnsurePrivateDir(excessSub); err == nil {
		t.Fatal("expected EnsurePrivateDir to reject inherited Temp ACE granting excess AccessMask")
	}

	broadTemp, err := os.MkdirTemp("", "rdp-broker-broadtemp-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(broadTemp) })
	setTestCustomDirDACL(t, broadTemp, ownerSID, usersSID, windows.FILE_WRITE_DATA)
	t.Setenv("TMP", broadTemp)
	t.Setenv("TEMP", broadTemp)

	broadSub := filepath.Join(broadTemp, "broad-sub")
	if err := os.Mkdir(broadSub, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := securefile.EnsurePrivateDir(broadSub); err == nil {
		t.Fatal("expected EnsurePrivateDir to reject broad Users SID even when present on Temp")
	}
}

func TestEnsurePrivateDirWindowsTempStrictACLChecks(t *testing.T) {
	const fileDeleteChild windows.ACCESS_MASK = 0x00000040

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid

	rdpUsersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinRemoteDesktopUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(RemoteDesktopUsers): %v", err)
	}

	t.Run("rejects_file_delete_child_on_temp_root_and_descendant", func(t *testing.T) {
		fakeTemp, err := os.MkdirTemp("", "rdp-broker-delchild-temp-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(fakeTemp) })
		setTestCustomDirDACL(t, fakeTemp, ownerSID, rdpUsersSID, windows.FILE_WRITE_DATA|fileDeleteChild|windows.SYNCHRONIZE)

		sub := filepath.Join(fakeTemp, "delchild-sub")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("TMP", fakeTemp)
		t.Setenv("TEMP", fakeTemp)

		if _, err := securefile.EnsurePrivateDir(sub); err == nil {
			t.Fatal("expected EnsurePrivateDir to reject FILE_DELETE_CHILD on Temp root/descendant")
		}
	})

	t.Run("rejects_generic_all_on_temp_root_and_descendant", func(t *testing.T) {
		fakeTemp, err := os.MkdirTemp("", "rdp-broker-genall-temp-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(fakeTemp) })
		setTestCustomDirDACL(t, fakeTemp, ownerSID, rdpUsersSID, windows.GENERIC_ALL)

		sub := filepath.Join(fakeTemp, "genall-sub")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("TMP", fakeTemp)
		t.Setenv("TEMP", fakeTemp)

		if _, err := securefile.EnsurePrivateDir(sub); err == nil {
			t.Fatal("expected EnsurePrivateDir to reject GENERIC_ALL on Temp root/descendant")
		}
	})

	t.Run("rejects_object_only_inherit_ace_on_temp_root", func(t *testing.T) {
		fakeTemp, err := os.MkdirTemp("", "rdp-broker-objinherit-temp-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(fakeTemp) })
		setTestCustomDirDACL(t, fakeTemp, ownerSID, rdpUsersSID, windows.FILE_WRITE_DATA|windows.SYNCHRONIZE)
		sub := filepath.Join(fakeTemp, "objinherit-sub")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		setDirDACLExtraWithoutPropagation(t, fakeTemp, ownerSID, []struct {
			sid         *windows.SID
			mask        windows.ACCESS_MASK
			inheritance uint32
		}{
			{
				sid:         rdpUsersSID,
				mask:        windows.FILE_WRITE_DATA | windows.SYNCHRONIZE,
				inheritance: windows.OBJECT_INHERIT_ACE | windows.INHERIT_ONLY_ACE,
			},
		})
		t.Setenv("TMP", fakeTemp)
		t.Setenv("TEMP", fakeTemp)

		if _, err := securefile.EnsurePrivateDir(sub); err == nil {
			t.Fatal("expected EnsurePrivateDir to reject descendant ACE when Temp only has object-only inherit ACE")
		}
	})

	t.Run("rejects_union_of_split_temp_aces", func(t *testing.T) {
		fakeTemp, err := os.MkdirTemp("", "rdp-broker-splitace-temp-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(fakeTemp) })
		setTestCustomDirDACL(t, fakeTemp, ownerSID, rdpUsersSID, windows.FILE_WRITE_DATA|windows.DELETE|windows.SYNCHRONIZE)
		sub := filepath.Join(fakeTemp, "splitace-sub")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		setDirDACLExtraWithoutPropagation(t, fakeTemp, ownerSID, []struct {
			sid         *windows.SID
			mask        windows.ACCESS_MASK
			inheritance uint32
		}{
			{
				sid:         rdpUsersSID,
				mask:        windows.FILE_WRITE_DATA | windows.SYNCHRONIZE,
				inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			},
			{
				sid:         rdpUsersSID,
				mask:        windows.DELETE | windows.SYNCHRONIZE,
				inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			},
		})
		t.Setenv("TMP", fakeTemp)
		t.Setenv("TEMP", fakeTemp)

		if _, err := securefile.EnsurePrivateDir(sub); err == nil {
			t.Fatal("expected EnsurePrivateDir to reject descendant ACE matching only union of split Temp ACEs")
		}
	})

	t.Run("rejects_write_dac_and_write_owner_on_temp_root_and_descendant", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mask windows.ACCESS_MASK
		}{
			{name: "write_dac", mask: windows.WRITE_DAC | windows.SYNCHRONIZE},
			{name: "write_owner", mask: windows.WRITE_OWNER | windows.SYNCHRONIZE},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fakeTemp, err := os.MkdirTemp("", "rdp-broker-wdac-temp-*")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.RemoveAll(fakeTemp) })
				setTestCustomDirDACL(t, fakeTemp, ownerSID, rdpUsersSID, tc.mask)

				sub := filepath.Join(fakeTemp, "wdac-sub")
				if err := os.Mkdir(sub, 0o700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("TMP", fakeTemp)
				t.Setenv("TEMP", fakeTemp)

				if _, err := securefile.EnsurePrivateDir(sub); err == nil {
					t.Fatalf("expected EnsurePrivateDir to reject %s on Temp root/descendant", tc.name)
				}
			})
		}
	})
}

func TestEnsurePrivateDirWindowsJunctionDotDotRejected(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	target := filepath.Join(base, "target-real", "nested")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(base, "junc")
	cmd := exec.Command("cmd", "/c", "mklink", "/J", junction, target)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	rawDir := junction + `\..`
	if _, err := securefile.EnsurePrivateDir(rawDir); err == nil {
		t.Fatalf("expected EnsurePrivateDir(%q) to reject junction/.. traversal", rawDir)
	}
	rawFile := junction + `\..\state.json`
	if _, err := securefile.EnsurePrivateDirForFile(rawFile); err == nil {
		t.Fatalf("expected EnsurePrivateDirForFile(%q) to reject junction/.. traversal", rawFile)
	}
}

func TestEnsurePrivateDirWindowsLongPathDACL(t *testing.T) {
	t.Parallel()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid

	dir := t.TempDir()
	seg := strings.Repeat("s", 60)
	for len(dir) < 260 {
		dir = filepath.Join(dir, seg)
	}
	if len(dir) <= 260 {
		t.Fatalf("dir length = %d, want > 260", len(dir))
	}

	resolved, err := securefile.EnsurePrivateDir(dir)
	if err != nil {
		t.Fatalf("EnsurePrivateDir(%d chars): %v", len(dir), err)
	}
	assertProtectedOwnerOnlyDACL(t, resolved, ownerSID)
}

func TestEnsurePrivateDirWindowsVolumeGUIDNotResolvedUnderCWD(t *testing.T) {
	volGUID := `\\?\Volume{00000000-0000-0000-0000-000000000000}`
	rawDir := volGUID + `\private`
	rawFile := rawDir + `\state.json`

	if got, err := securefile.ToWinLongPath(rawFile); err != nil || got != rawFile {
		t.Fatalf("ToWinLongPath(%q) = (%q, %v), must preserve volume GUID namespace", rawFile, got, err)
	}

	cwd := t.TempDir()
	t.Chdir(cwd)
	if _, err := securefile.EnsurePrivateDirForFile(rawFile); err == nil {
		t.Fatalf("expected EnsurePrivateDirForFile(%q) to fail for nonexistent volume GUID", rawFile)
	}
	entries, err := os.ReadDir(cwd)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("EnsurePrivateDirForFile(%q) created unexpected entries under CWD %q: %v", rawFile, cwd, entries)
	}
}

func TestWriteOwnerOnlyFileWindowsDACLAndLongPath(t *testing.T) {
	t.Parallel()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid
	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Users): %v", err)
	}

	dir := filepath.Join(t.TempDir(), "users-read-parent")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	setTestCustomDirDACL(t, dir, ownerSID, usersSID, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_EXECUTE)

	target := filepath.Join(dir, "secret.dat")
	if err := securefile.WriteOwnerOnlyFile(target, []byte("secret-bytes")); err != nil {
		t.Fatalf("WriteOwnerOnlyFile: %v", err)
	}
	assertProtectedOwnerOnlyDACL(t, target, ownerSID)
	if daclContainsSID(t, target, usersSID) {
		t.Fatalf("%q unexpectedly grants access to BUILTIN\\Users", target)
	}

	// Long path (>260 chars) private dir + owner-only file.
	longDir := t.TempDir()
	seg := strings.Repeat("s", 60)
	for len(longDir) < 260 {
		longDir = filepath.Join(longDir, seg)
	}
	longTarget := filepath.Join(longDir, "long-secret.dat")
	if len(longTarget) <= 260 {
		t.Fatalf("longTarget len = %d, want > 260", len(longTarget))
	}
	if err := securefile.WriteOwnerOnlyFile(longTarget, []byte("long-secret")); err != nil {
		t.Fatalf("WriteOwnerOnlyFile(long): %v", err)
	}
	assertProtectedOwnerOnlyDACL(t, longDir, ownerSID)
	assertProtectedOwnerOnlyDACL(t, longTarget, ownerSID)
}

func TestWriteOwnerOnlyFileAtWindowsDACLAndArbitraryParent(t *testing.T) {
	t.Parallel()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid
	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Users): %v", err)
	}

	// Non-private parent granting BUILTIN\Users read+execute only: WriteOwnerOnlyFileAt
	// accepts read-only shared parents without mutating the parent DACL, while the
	// written file receives a protected owner-only DACL. Untrusted write parents
	// (BUILTIN\Users GENERIC_ALL) and junctions are rejected.
	dir := filepath.Join(t.TempDir(), "users-ro-parent")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	setTestCustomDirDACL(t, dir, ownerSID, usersSID, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_EXECUTE)

	target := filepath.Join(dir, "diag.json")
	if err := securefile.WriteOwnerOnlyFileAt(target, []byte("first")); err != nil {
		t.Fatalf("WriteOwnerOnlyFileAt(first): %v", err)
	}
	if got, err := securefile.ReadOwnerOnlyFile(target, 1024); err != nil || string(got) != "first" {
		t.Fatalf("ReadOwnerOnlyFile(first) = (%q, %v), want (%q, nil)", got, err, "first")
	}
	if daclContainsSID(t, target, usersSID) {
		t.Fatalf("%q unexpectedly grants access to BUILTIN\\Users", target)
	}
	if !daclContainsSID(t, dir, usersSID) {
		t.Fatalf("parent dir %q DACL was unexpectedly mutated", dir)
	}

	if err := securefile.WriteOwnerOnlyFileAt(target, []byte("second")); err != nil {
		t.Fatalf("WriteOwnerOnlyFileAt(second): %v", err)
	}
	if got, err := securefile.ReadOwnerOnlyFile(target, 1024); err != nil || string(got) != "second" {
		t.Fatalf("ReadOwnerOnlyFile(second) = (%q, %v), want (%q, nil)", got, err, "second")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "second" {
		t.Fatalf("content = %q, want %q", got, "second")
	}

	writableDir := filepath.Join(t.TempDir(), "users-rw-parent")
	if err := os.MkdirAll(writableDir, 0o755); err != nil {
		t.Fatal(err)
	}
	setTestCustomDirDACL(t, writableDir, ownerSID, usersSID, windows.GENERIC_ALL)
	if err := securefile.WriteOwnerOnlyFileAt(filepath.Join(writableDir, "diag.json"), []byte("bad")); err == nil {
		t.Fatal("WriteOwnerOnlyFileAt succeeded inside BUILTIN\\Users writable parent, want error")
	}

	juncDir := filepath.Join(t.TempDir(), "junc-parent")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", juncDir, dir).CombinedOutput(); err == nil {
		if err := securefile.WriteOwnerOnlyFileAt(filepath.Join(juncDir, "diag.json"), []byte("bad")); err == nil {
			t.Fatal("WriteOwnerOnlyFileAt succeeded inside junction parent, want error")
		}
	} else {
		t.Logf("mklink /J unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}
}

func TestReplaceFileDurableWindowsRealSharingViolationRetry(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	dstPath := filepath.Join(dir, "contended.dat")
	if err := securefile.WriteOwnerOnlyFile(dstPath, []byte("initial")); err != nil {
		t.Fatalf("WriteOwnerOnlyFile(initial): %v", err)
	}

	openNoDeleteShare := func(path string) windows.Handle {
		p, err := windows.UTF16PtrFromString(path)
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateFile(
			p,
			windows.GENERIC_READ,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, // omit FILE_SHARE_DELETE
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_ATTRIBUTE_NORMAL,
			0,
		)
		if err != nil {
			t.Fatalf("CreateFile(%q): %v", path, err)
		}
		return h
	}

	// Transient contention: release handle after 25 ms -> bounded retry succeeds.
	h1 := openNoDeleteShare(dstPath)
	go func() {
		time.Sleep(25 * time.Millisecond)
		_ = windows.CloseHandle(h1)
	}()
	if err := securefile.WriteOwnerOnlyFile(dstPath, []byte("recovered")); err != nil {
		_ = windows.CloseHandle(h1)
		t.Fatalf("WriteOwnerOnlyFile under transient sharing contention: %v", err)
	}
	got, err := os.ReadFile(dstPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "recovered" {
		t.Fatalf("dst = %q, want %q", got, "recovered")
	}

	// Persistent contention: hold handle open for entire call -> bounded retry fails closed.
	h2 := openNoDeleteShare(dstPath)
	defer func() { _ = windows.CloseHandle(h2) }()
	if err := securefile.WriteOwnerOnlyFile(dstPath, []byte("should-fail")); err == nil {
		t.Fatal("expected WriteOwnerOnlyFile to fail closed when sharing violation persists")
	}
	still, err := os.ReadFile(dstPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(still) != "recovered" {
		t.Fatalf("dst = %q after failed replace, want %q", still, "recovered")
	}
}

func TestReadOwnerOnlyFileWindowsDACLAndLongPath(t *testing.T) {
	t.Parallel()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid
	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Users): %v", err)
	}

	dir := t.TempDir()
	// 1. Plain os.WriteFile in TempDir has inherited/unprotected DACL -> must fail closed.
	unprotected := filepath.Join(dir, "unprotected.link")
	if err := os.WriteFile(unprotected, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := securefile.ReadOwnerOnlyFile(unprotected, 1024); !errors.Is(err, securefile.ErrInsecurePermissions) {
		t.Fatalf("ReadOwnerOnlyFile(unprotected) err = %v, want ErrInsecurePermissions", err)
	}

	// 2. Protected DACL that still grants access to BUILTIN\Users -> must fail closed.
	broadProtected := filepath.Join(dir, "broad-protected.link")
	if err := os.WriteFile(broadProtected, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	setTestCustomDirDACL(t, broadProtected, ownerSID, usersSID, windows.FILE_GENERIC_READ)
	if _, err := securefile.ReadOwnerOnlyFile(broadProtected, 1024); !errors.Is(err, securefile.ErrInsecurePermissions) {
		t.Fatalf("ReadOwnerOnlyFile(broadProtected) err = %v, want ErrInsecurePermissions", err)
	}

	// 3. Protected DACL with a DENY ACE -> must fail closed.
	denyProtected := filepath.Join(dir, "deny-protected.link")
	if err := os.WriteFile(denyProtected, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(ownerSID)
	pinner.Pin(usersSID)
	denyEA := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.FILE_WRITE_DATA,
			AccessMode:        windows.DENY_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(usersSID),
			},
		},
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
	}
	denyDACL, err := windows.ACLFromEntries(denyEA, nil)
	if err != nil {
		t.Fatalf("ACLFromEntries(deny): %v", err)
	}
	if err := windows.SetNamedSecurityInfo(
		denyProtected,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, denyDACL, nil,
	); err != nil {
		t.Fatalf("SetNamedSecurityInfo(deny): %v", err)
	}
	if _, err := securefile.ReadOwnerOnlyFile(denyProtected, 1024); !errors.Is(err, securefile.ErrInsecurePermissions) {
		t.Fatalf("ReadOwnerOnlyFile(denyProtected) err = %v, want ErrInsecurePermissions", err)
	}

	// 4. Long path (>260 chars) written via WriteOwnerOnlyFile -> succeeds.
	longDir := t.TempDir()
	seg := strings.Repeat("r", 60)
	for len(longDir) < 260 {
		longDir = filepath.Join(longDir, seg)
	}
	longTarget := filepath.Join(longDir, "long-client.link")
	if len(longTarget) <= 260 {
		t.Fatalf("longTarget len = %d, want > 260", len(longTarget))
	}
	wantLong := []byte("rdpbroker://long@example.com:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n")
	if err := securefile.WriteOwnerOnlyFile(longTarget, wantLong); err != nil {
		t.Fatalf("WriteOwnerOnlyFile(long): %v", err)
	}
	gotLong, err := securefile.ReadOwnerOnlyFile(longTarget, 1024)
	if err != nil {
		t.Fatalf("ReadOwnerOnlyFile(long): %v", err)
	}
	if string(gotLong) != string(wantLong) {
		t.Fatalf("got %q, want %q", gotLong, wantLong)
	}
}

func TestStageFileWindowsACL(t *testing.T) {
	t.Parallel()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid
	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Users): %v", err)
	}

	dir := filepath.Join(t.TempDir(), "users-read-parent")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	setTestCustomDirDACL(t, dir, ownerSID, usersSID, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_EXECUTE)

	// 0600 staged file gets protected owner-only DACL (stripping inherited BUILTIN\Users).
	secretTmp, err := securefile.StageFile(dir, ".stage-key-*", []byte("key"), 0o600)
	if err != nil {
		t.Fatalf("StageFile(0600): %v", err)
	}
	defer func() { _ = os.Remove(secretTmp) }()
	assertProtectedOwnerOnlyDACL(t, secretTmp, ownerSID)
	if daclContainsSID(t, secretTmp, usersSID) {
		t.Fatalf("%q unexpectedly grants BUILTIN\\Users access", secretTmp)
	}

	// 0644 staged file leaves inherited Windows ACL intact for public certs.
	pubTmp, err := securefile.StageFile(dir, ".stage-cert-*", []byte("cert"), 0o644)
	if err != nil {
		t.Fatalf("StageFile(0644): %v", err)
	}
	defer func() { _ = os.Remove(pubTmp) }()
	if !daclContainsSID(t, pubTmp, usersSID) {
		t.Fatalf("%q expected inherited BUILTIN\\Users read access on 0644 staged cert", pubTmp)
	}
}

func TestEnsureOwnerOnlyFileWindowsDACL(t *testing.T) {
	t.Parallel()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid
	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Users): %v", err)
	}

	dir := filepath.Join(t.TempDir(), "users-read-parent")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	setTestCustomDirDACL(t, dir, ownerSID, usersSID, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_EXECUTE)

	// 1. Existing file with inherited broad DACL is tightened to protected owner-only DACL.
	inherited := filepath.Join(dir, "inherited.key")
	if err := os.WriteFile(inherited, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !daclContainsSID(t, inherited, usersSID) {
		t.Fatalf("precondition failed: %q did not inherit BUILTIN\\Users", inherited)
	}
	if err := securefile.EnsureOwnerOnlyFile(inherited); err != nil {
		t.Fatalf("EnsureOwnerOnlyFile(inherited): %v", err)
	}
	if _, err := securefile.ReadOwnerOnlyFile(inherited, 1024); err != nil {
		t.Fatalf("ReadOwnerOnlyFile(inherited): %v", err)
	}
	if daclContainsSID(t, inherited, usersSID) {
		t.Fatalf("%q still grants BUILTIN\\Users after EnsureOwnerOnlyFile", inherited)
	}

	// 2. Calling again on already-protected file is a clean no-op.
	if err := securefile.EnsureOwnerOnlyFile(inherited); err != nil {
		t.Fatalf("EnsureOwnerOnlyFile(idempotent): %v", err)
	}

	// 3. Explicit protected DACL granting BUILTIN\Users is tightened.
	broadProtected := filepath.Join(dir, "broad-protected.key")
	if err := os.WriteFile(broadProtected, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	setTestCustomDirDACL(t, broadProtected, ownerSID, usersSID, windows.FILE_GENERIC_READ)
	if err := securefile.EnsureOwnerOnlyFile(broadProtected); err != nil {
		t.Fatalf("EnsureOwnerOnlyFile(broadProtected): %v", err)
	}
	if _, err := securefile.ReadOwnerOnlyFile(broadProtected, 1024); err != nil {
		t.Fatalf("ReadOwnerOnlyFile(broadProtected): %v", err)
	}

	// 4. Long path (>260 chars) with inherited DACL is tightened via single-handle path.
	longDir := dir
	seg := strings.Repeat("e", 60)
	for len(longDir) < 260 {
		longDir = filepath.Join(longDir, seg)
	}
	if err := os.MkdirAll(longDir, 0o755); err != nil {
		t.Fatal(err)
	}
	longKey := filepath.Join(longDir, "long.key")
	if len(longKey) <= 260 {
		t.Fatalf("longKey len = %d, want > 260", len(longKey))
	}
	if err := os.WriteFile(longKey, []byte("long-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := securefile.EnsureOwnerOnlyFile(longKey); err != nil {
		t.Fatalf("EnsureOwnerOnlyFile(longKey): %v", err)
	}
	if _, err := securefile.ReadOwnerOnlyFile(longKey, 1024); err != nil {
		t.Fatalf("ReadOwnerOnlyFile(longKey): %v", err)
	}

	// 5. Symlink is rejected without mutating victim target.
	victim := filepath.Join(dir, "victim.key")
	if err := os.WriteFile(victim, []byte("victim"), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "sym.key")
	if err := os.Symlink(victim, sym); err == nil {
		if err := securefile.EnsureOwnerOnlyFile(sym); !errors.Is(err, securefile.ErrSymlink) {
			t.Fatalf("EnsureOwnerOnlyFile(symlink) = %v, want ErrSymlink", err)
		}
		if !daclContainsSID(t, victim, usersSID) {
			t.Fatalf("victim %q DACL mutated through symlink", victim)
		}
	}
}

func TestOpenOwnerOnlyAppendFileWindowsDACL(t *testing.T) {
	t.Parallel()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid
	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Users): %v", err)
	}

	dir := filepath.Join(t.TempDir(), "users-read-parent")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	setTestCustomDirDACL(t, dir, ownerSID, usersSID, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_EXECUTE)

	// 1. Newly created append file gets protected owner-only DACL immediately.
	newLog := filepath.Join(dir, "new-replay.log")
	f1, err := securefile.OpenOwnerOnlyAppendFile(newLog)
	if err != nil {
		t.Fatalf("OpenOwnerOnlyAppendFile(new): %v", err)
	}
	if _, err := securefile.ReadOwnerOnlyFile(newLog, 1024); err != nil {
		_ = f1.Close()
		t.Fatalf("ReadOwnerOnlyFile(newLog): %v", err)
	}
	if daclContainsSID(t, newLog, usersSID) {
		_ = f1.Close()
		t.Fatalf("%q unexpectedly grants BUILTIN\\Users", newLog)
	}
	if _, err := f1.WriteString("entry1\n"); err != nil {
		_ = f1.Close()
		t.Fatal(err)
	}
	if err := f1.Close(); err != nil {
		t.Fatal(err)
	}

	// 2. Pre-existing file with inherited BUILTIN\Users DACL is tightened on append-open.
	existingLog := filepath.Join(dir, "existing-replay.log")
	if err := os.WriteFile(existingLog, []byte("old-entry\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !daclContainsSID(t, existingLog, usersSID) {
		t.Fatalf("precondition failed: %q did not inherit BUILTIN\\Users", existingLog)
	}
	f2, err := securefile.OpenOwnerOnlyAppendFile(existingLog)
	if err != nil {
		t.Fatalf("OpenOwnerOnlyAppendFile(existing): %v", err)
	}
	if _, err := f2.WriteString("new-entry\n"); err != nil {
		_ = f2.Close()
		t.Fatal(err)
	}
	if err := f2.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := securefile.ReadOwnerOnlyFile(existingLog, 1024); err != nil {
		t.Fatalf("ReadOwnerOnlyFile(existingLog): %v", err)
	}
	if daclContainsSID(t, existingLog, usersSID) {
		t.Fatalf("%q still grants BUILTIN\\Users after OpenOwnerOnlyAppendFile", existingLog)
	}
	got, err := os.ReadFile(existingLog)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "old-entry\nnew-entry\n" {
		t.Fatalf("existingLog content = %q, want %q", got, "old-entry\nnew-entry\n")
	}

	// 3. Symlink is rejected without mutating target DACL.
	victim := filepath.Join(dir, "victim-replay.log")
	if err := os.WriteFile(victim, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "sym-replay.log")
	if err := os.Symlink(victim, sym); err == nil {
		if f, err := securefile.OpenOwnerOnlyAppendFile(sym); !errors.Is(err, securefile.ErrSymlink) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("OpenOwnerOnlyAppendFile(symlink) = %v, want ErrSymlink", err)
		}
		if !daclContainsSID(t, victim, usersSID) {
			t.Fatalf("victim %q DACL mutated through symlink", victim)
		}
	}

	// 4. Dangling symlink is rejected without creating target.
	danglingTarget := filepath.Join(dir, "dangling-target.log")
	danglingSym := filepath.Join(dir, "dangling-replay.log")
	if err := os.Symlink(danglingTarget, danglingSym); err == nil {
		if f, err := securefile.OpenOwnerOnlyAppendFile(danglingSym); !errors.Is(err, securefile.ErrSymlink) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("OpenOwnerOnlyAppendFile(dangling symlink) = %v, want ErrSymlink", err)
		}
		if _, err := os.Lstat(danglingTarget); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("dangling target unexpectedly created: err=%v", err)
		}
	}
}

func TestToWinLongPathRejectsTraversalAndDeviceNamespaces(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{
		"",
		"C:\\temp\\bad\x00.txt",
		`\??\C:\Windows\System32`,
		`/??/C:/Windows/System32`,
		`\\.\PhysicalDrive0`,
		`//./PhysicalDrive0`,
		`/?/C:/temp`,
		`//?/C:/temp`,
		`\\?\C:\temp\..\other`,
		`\\?\C:\temp\.\other`,
		`\\?\C:/temp/file.txt`,
		`\\?\C:relative.txt`,
		`\\?\GLOBALROOT\Device\HarddiskVolume1`,
		`\\?\UNC\server`,
		`\\?\UNC\server\share\..\escape`,
		`\\?\Volume{not-a-guid}\foo`,
	} {
		if got, err := securefile.ToWinLongPath(bad); err == nil {
			t.Fatalf("ToWinLongPath(%q) = %q, want error", bad, got)
		}
	}

	for _, okPath := range []string{
		`\\?\C:\valid\sub\file.dat`,
		`\\?\UNC\server\share\sub\file.dat`,
		`\\?\Volume{12345678-1234-1234-1234-123456789abc}\sub\file.dat`,
	} {
		if got, err := securefile.ToWinLongPath(okPath); err != nil || got != okPath {
			t.Fatalf("ToWinLongPath(%q) = (%q, %v), want (%q, nil)", okPath, got, err, okPath)
		}
	}
}

func TestAcquireFileLockSetsProtectedOwnerOnlyDACLOnWindows(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	lockPath := filepath.Join(dir, "new.lock")
	l, err := securefile.AcquireFileLock(lockPath)
	if err != nil {
		t.Fatalf("AcquireFileLock: %v", err)
	}
	defer func() { _ = l.Release() }()

	sd, err := windows.GetNamedSecurityInfo(lockPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%q): %v", lockPath, err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control: %v", err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("lock file %q missing SE_DACL_PROTECTED", lockPath)
	}

	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}
	if daclContainsSID(t, lockPath, usersSID) {
		t.Fatalf("lock file %q unexpectedly grants access to BUILTIN\\Users", lockPath)
	}

	// Preexisting lock with inherited/permissive DACL must fail closed.
	unprotectedLock := filepath.Join(dir, "legacy.lock")
	if err := os.WriteFile(unprotectedLock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	setTestCustomDirDACL(t, unprotectedLock, tu.User.Sid, usersSID, windows.GENERIC_ALL)
	if _, err := securefile.AcquireFileLock(unprotectedLock); !errors.Is(err, securefile.ErrInsecurePermissions) {
		t.Fatalf("AcquireFileLock(unprotected preexisting) = %v, want ErrInsecurePermissions", err)
	}
}
