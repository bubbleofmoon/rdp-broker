//go:build windows

package adminapi

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func assertProtectedOwnerOnlyDACL(t *testing.T, targetPath string, ownerSID *windows.SID) {
	t.Helper()

	winPath, err := toWinLongPath(targetPath)
	if err != nil {
		t.Fatalf("toWinLongPath(%q): %v", targetPath, err)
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

func TestAcquireRuntimeStateWindowsOwnerOnlyDACL(t *testing.T) {
	t.Parallel()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid

	dir := filepath.Join(t.TempDir(), "protected-state-dir")
	statePath := filepath.Join(dir, ServerStateFile)

	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		AdminAddr: "127.0.0.1:19095",
		Token:     "windows-dacl-secret-token",
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState: %v", err)
	}
	defer func() {
		if rerr := lease.Release(); rerr != nil {
			t.Fatalf("Release: %v", rerr)
		}
	}()

	assertProtectedOwnerOnlyDACL(t, dir, ownerSID)
	assertProtectedOwnerOnlyDACL(t, statePath, ownerSID)
	assertProtectedOwnerOnlyDACL(t, statePath+".lock", ownerSID)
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
	sd, err := windows.GetNamedSecurityInfo(targetPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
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

func TestAcquireRuntimeStateRejectsUnsafeExistingCustomParentDirWithoutMutatingDACL(t *testing.T) {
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

	// Pre-create an existing custom directory with a permissive Everyone write ACE.
	customDir := filepath.Join(t.TempDir(), "existing-unsafe-custom-dir")
	if err := os.MkdirAll(customDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	setTestCustomDirDACL(t, customDir, ownerSID, everyoneSID, windows.GENERIC_ALL)

	statePath := filepath.Join(customDir, ServerStateFile)
	if _, err := AcquireRuntimeState(statePath, RuntimeState{
		AdminAddr: "127.0.0.1:19096",
		Token:     "windows-custom-dir-token",
	}); err == nil {
		t.Fatal("expected AcquireRuntimeState to reject unsafe existing custom parent dir")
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
	if _, err := AcquireRuntimeState(filepath.Join(usersDir, ServerStateFile), RuntimeState{
		AdminAddr: "127.0.0.1:19098",
		Token:     "windows-users-dir-token",
	}); err == nil {
		t.Fatal("expected AcquireRuntimeState to reject existing dir granting Users write access")
	}
	if !daclContainsSID(t, usersDir, usersSID) {
		t.Fatal("existing Users-writable dir DACL was mutated despite rejection")
	}
}

func TestAcquireRuntimeStatePreservesSafeExistingCustomParentDirDACL(t *testing.T) {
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

	// Pre-create an existing custom directory granting Everyone read-only access (no write/modify/DACL bits).
	customDir := filepath.Join(t.TempDir(), "existing-safe-custom-dir")
	if err := os.MkdirAll(customDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	setTestCustomDirDACL(t, customDir, ownerSID, everyoneSID, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_EXECUTE)

	statePath := filepath.Join(customDir, ServerStateFile)
	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		AdminAddr: "127.0.0.1:19097",
		Token:     "windows-safe-custom-dir-token",
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState(safe existing custom dir): %v", err)
	}
	defer func() {
		if rerr := lease.Release(); rerr != nil {
			t.Fatalf("Release: %v", rerr)
		}
	}()

	// Existing directory DACL must NOT be overwritten, while state and lock files get protected owner-only DACLs.
	if !daclContainsSID(t, customDir, everyoneSID) {
		t.Fatal("existing safe custom dir DACL was unexpectedly overwritten")
	}
	assertProtectedOwnerOnlyDACL(t, statePath, ownerSID)
	assertProtectedOwnerOnlyDACL(t, statePath+".lock", ownerSID)
}

func TestAcquireRuntimeStateRejectsUnsafeWindowsAncestorDirWithoutMutatingDACL(t *testing.T) {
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
	if lease, err := AcquireRuntimeState(filepath.Join(childDir, ServerStateFile), RuntimeState{
		AdminAddr: "127.0.0.1:19099",
		Token:     "windows-unsafe-ancestor-token",
	}); err == nil {
		_ = lease.Release()
		t.Fatal("expected AcquireRuntimeState under unsafe Windows ancestor dir to fail")
	}
	if _, statErr := os.Lstat(filepath.Join(unsafeAncestor, "nested")); !os.IsNotExist(statErr) {
		t.Fatalf("unsafe ancestor allowed creating nested dir (statErr=%v)", statErr)
	}
	if !daclContainsSID(t, unsafeAncestor, everyoneSID) {
		t.Fatal("unsafe ancestor DACL was mutated despite rejection")
	}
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

func TestAcquireRuntimeStateWindowsTempExcessMaskRejected(t *testing.T) {
	// Not parallel: overrides TEMP/TMP for os.TempDir().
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
	// First grant FILE_WRITE_DATA | DELETE so excessSub inherits both via real OS inheritance.
	setTestCustomDirDACL(t, fakeTemp, ownerSID, rdpUsersSID, windows.FILE_WRITE_DATA|windows.DELETE|windows.SYNCHRONIZE)
	excessSub := filepath.Join(fakeTemp, "excess-sub")
	if err := os.Mkdir(excessSub, 0o700); err != nil {
		t.Fatal(err)
	}
	// Now restrict fakeTemp to FILE_WRITE_DATA only WITHOUT propagating to excessSub,
	// then create safeSub which inherits only FILE_WRITE_DATA.
	setDirDACLWithoutPropagation(t, fakeTemp, ownerSID, rdpUsersSID, windows.FILE_WRITE_DATA|windows.SYNCHRONIZE)
	safeSub := filepath.Join(fakeTemp, "safe-sub")
	if err := os.Mkdir(safeSub, 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TMP", fakeTemp)
	t.Setenv("TEMP", fakeTemp)

	lease, err := AcquireRuntimeState(filepath.Join(safeSub, ServerStateFile), RuntimeState{
		AdminAddr: "127.0.0.1:19110",
		Token:     "windows-temp-safe-mask-token",
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState(safe inherited temp mask): %v", err)
	}
	_ = lease.Release()

	if lease, err := AcquireRuntimeState(filepath.Join(excessSub, ServerStateFile), RuntimeState{
		AdminAddr: "127.0.0.1:19111",
		Token:     "windows-temp-excess-mask-token",
	}); err == nil {
		_ = lease.Release()
		t.Fatal("expected AcquireRuntimeState to reject inherited Temp ACE granting excess AccessMask")
	}

	// Even if fakeTemp grants a broad untrusted SID (BuiltinUsers), Temp exception must still reject it.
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
	if lease, err := AcquireRuntimeState(filepath.Join(broadSub, ServerStateFile), RuntimeState{
		AdminAddr: "127.0.0.1:19112",
		Token:     "windows-temp-broad-sid-token",
	}); err == nil {
		_ = lease.Release()
		t.Fatal("expected AcquireRuntimeState to reject broad Users SID even when present on Temp")
	}
}

func TestAcquireRuntimeStateWindowsTempStrictACLChecks(t *testing.T) {
	// Not parallel: overrides TEMP/TMP for os.TempDir().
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

		if lease, err := AcquireRuntimeState(filepath.Join(sub, ServerStateFile), RuntimeState{
			AdminAddr: "127.0.0.1:19113",
			Token:     "windows-temp-delchild-token",
		}); err == nil {
			_ = lease.Release()
			t.Fatal("expected AcquireRuntimeState to reject FILE_DELETE_CHILD on Temp root/descendant")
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

		if lease, err := AcquireRuntimeState(filepath.Join(sub, ServerStateFile), RuntimeState{
			AdminAddr: "127.0.0.1:19114",
			Token:     "windows-temp-genall-token",
		}); err == nil {
			_ = lease.Release()
			t.Fatal("expected AcquireRuntimeState to reject GENERIC_ALL on Temp root/descendant")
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
		// Replace fakeTemp DACL without propagation to only have OBJECT_INHERIT_ACE|INHERIT_ONLY_ACE
		// (not container-inheritable).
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

		if lease, err := AcquireRuntimeState(filepath.Join(sub, ServerStateFile), RuntimeState{
			AdminAddr: "127.0.0.1:19115",
			Token:     "windows-temp-objinherit-token",
		}); err == nil {
			_ = lease.Release()
			t.Fatal("expected AcquireRuntimeState to reject descendant ACE when Temp only has object-only inherit ACE")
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
		// Replace fakeTemp DACL without propagation with two distinct ACEs whose union
		// equals sub's single inherited ACE, verifying exact single-ACE matching.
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

		if lease, err := AcquireRuntimeState(filepath.Join(sub, ServerStateFile), RuntimeState{
			AdminAddr: "127.0.0.1:19116",
			Token:     "windows-temp-splitace-token",
		}); err == nil {
			_ = lease.Release()
			t.Fatal("expected AcquireRuntimeState to reject descendant ACE matching only union of split Temp ACEs")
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

				if lease, err := AcquireRuntimeState(filepath.Join(sub, ServerStateFile), RuntimeState{
					AdminAddr: "127.0.0.1:19117",
					Token:     "windows-temp-wdac-token",
				}); err == nil {
					_ = lease.Release()
					t.Fatalf("expected AcquireRuntimeState to reject %s on Temp root/descendant", tc.name)
				}
			})
		}
	})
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

	lock, err := AcquireFileLock(lockPath)
	if err != nil {
		t.Fatalf("AcquireFileLock(%d chars): %v", len(lockPath), err)
	}
	t.Cleanup(func() { _ = lock.Release() })

	if _, err := AcquireFileLock(lockPath); !errors.Is(err, ErrLockContention) {
		t.Fatalf("second AcquireFileLock(%d chars) = %v, want ErrLockContention", len(lockPath), err)
	}
	if err := lock.Release(); err != nil {
		t.Fatalf("Release(%d chars): %v", len(lockPath), err)
	}
	if _, err := os.Stat(lockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock file still exists after Release: err=%v", err)
	}
}

func TestAcquireRuntimeStateWindowsJunctionDotDotRejected(t *testing.T) {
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

	rawStatePath := junction + `\..\` + ServerStateFile
	if lease, err := AcquireRuntimeState(rawStatePath, RuntimeState{
		AdminAddr: "127.0.0.1:19120",
		Token:     "windows-junction-dotdot-token",
	}); err == nil {
		_ = lease.Release()
		t.Fatalf("expected AcquireRuntimeState(%q) to reject junction/.. traversal", rawStatePath)
	}
}

func TestAcquireRuntimeStateWindowsLongPathDACL(t *testing.T) {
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
	statePath := filepath.Join(dir, ServerStateFile)
	if len(statePath) <= 260 {
		t.Fatalf("statePath length = %d, want > 260", len(statePath))
	}

	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		AdminAddr: "127.0.0.1:19121",
		Token:     "windows-long-path-dacl-token",
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState(%d chars): %v", len(statePath), err)
	}
	defer func() {
		if rerr := lease.Release(); rerr != nil {
			t.Fatalf("Release(%d chars): %v", len(statePath), rerr)
		}
	}()

	assertProtectedOwnerOnlyDACL(t, dir, ownerSID)
	assertProtectedOwnerOnlyDACL(t, statePath, ownerSID)
	assertProtectedOwnerOnlyDACL(t, statePath+".lock", ownerSID)
}

func TestAcquireRuntimeStateWindowsVolumeGUIDNotResolvedUnderCWD(t *testing.T) {
	volGUID := `\\?\Volume{00000000-0000-0000-0000-000000000000}`
	rawStatePath := volGUID + `\private\` + ServerStateFile

	if got := stripWinExtendedPrefix(rawStatePath); got != rawStatePath {
		t.Fatalf("stripWinExtendedPrefix(%q) = %q, must preserve volume GUID namespace", rawStatePath, got)
	}
	if got := stripWinExtendedPrefix(`\\?\C:\foo`); got != `C:\foo` {
		t.Fatalf("stripWinExtendedPrefix(drive) = %q, want C:\\foo", got)
	}
	if got := stripWinExtendedPrefix(`\\?\UNC\srv\share\foo`); got != `\\srv\share\foo` {
		t.Fatalf("stripWinExtendedPrefix(UNC) = %q, want \\\\srv\\share\\foo", got)
	}

	rawDir, base, err := splitRawStatePath(rawStatePath)
	if err != nil {
		t.Fatalf("splitRawStatePath(%q): %v", rawStatePath, err)
	}
	if rawDir != volGUID+`\private` || base != ServerStateFile {
		t.Fatalf("splitRawStatePath = (%q, %q), want (%q, %q)", rawDir, base, volGUID+`\private`, ServerStateFile)
	}

	cwd := t.TempDir()
	t.Chdir(cwd)
	if lease, err := AcquireRuntimeState(rawStatePath, RuntimeState{
		AdminAddr: "127.0.0.1:19122",
		Token:     "windows-volguid-token",
	}); err == nil {
		_ = lease.Release()
		t.Fatalf("expected AcquireRuntimeState(%q) to fail for nonexistent volume GUID", rawStatePath)
	}
	entries, err := os.ReadDir(cwd)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("AcquireRuntimeState(%q) created unexpected entries under CWD %q: %v", rawStatePath, cwd, entries)
	}
}

func TestVerifySafeRootAncestorACL(t *testing.T) {
	t.Parallel()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid
	authUsersSID, err := windows.CreateWellKnownSid(windows.WinAuthenticatedUserSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(AuthenticatedUsers): %v", err)
	}
	rdpUsersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinRemoteDesktopUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(RemoteDesktopUsers): %v", err)
	}

	// Host volume root (e.g. C:\) must pass.
	volRoot := filepath.VolumeName(t.TempDir()) + `\`
	if err := verifySafeRootAncestorACL(volRoot); err != nil {
		t.Fatalf("verifySafeRootAncestorACL(%q): %v", volRoot, err)
	}

	// Safe root DACL: AuthenticatedUsers has FILE_APPEND_DATA (no delete-child) + INHERIT_ONLY_ACE GENERIC_ALL.
	safeRoot := filepath.Join(t.TempDir(), "safe-root")
	if err := os.Mkdir(safeRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	setDirDACLExtraWithoutPropagation(t, safeRoot, ownerSID, []struct {
		sid         *windows.SID
		mask        windows.ACCESS_MASK
		inheritance uint32
	}{
		{
			sid:         authUsersSID,
			mask:        windows.FILE_APPEND_DATA | windows.SYNCHRONIZE,
			inheritance: windows.NO_INHERITANCE,
		},
		{
			sid:         authUsersSID,
			mask:        windows.GENERIC_ALL,
			inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT | windows.INHERIT_ONLY_ACE,
		},
	})
	if err := verifySafeRootAncestorACL(safeRoot); err != nil {
		t.Fatalf("verifySafeRootAncestorACL(safeRoot): %v", err)
	}

	// Unsafe root DACLs: untrusted SID with FILE_DELETE_CHILD, WRITE_DAC, WRITE_OWNER, or GENERIC_ALL.
	for _, tc := range []struct {
		name string
		mask windows.ACCESS_MASK
	}{
		{name: "file_delete_child", mask: fileDeleteChild | windows.SYNCHRONIZE},
		{name: "write_dac", mask: windows.WRITE_DAC | windows.SYNCHRONIZE},
		{name: "write_owner", mask: windows.WRITE_OWNER | windows.SYNCHRONIZE},
		{name: "generic_all", mask: windows.GENERIC_ALL},
	} {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			badRoot := filepath.Join(t.TempDir(), "bad-root-"+tc.name)
			if err := os.Mkdir(badRoot, 0o700); err != nil {
				t.Fatal(err)
			}
			setDirDACLExtraWithoutPropagation(t, badRoot, ownerSID, []struct {
				sid         *windows.SID
				mask        windows.ACCESS_MASK
				inheritance uint32
			}{
				{
					sid:         rdpUsersSID,
					mask:        tc.mask,
					inheritance: windows.NO_INHERITANCE,
				},
			})
			if err := verifySafeRootAncestorACL(badRoot); err == nil {
				t.Fatalf("expected verifySafeRootAncestorACL to reject %s", tc.name)
			}
		})
	}
}

func TestCanonicalTempMatchingHandles83ShortAliases(t *testing.T) {
	shortOf := func(p string) string {
		ptr, err := windows.UTF16PtrFromString(p)
		if err != nil {
			t.Fatalf("UTF16PtrFromString(%q): %v", p, err)
		}
		n, err := windows.GetShortPathName(ptr, nil, 0)
		if err != nil || n == 0 {
			return p
		}
		buf := make([]uint16, n)
		n2, err := windows.GetShortPathName(ptr, &buf[0], n)
		if err != nil || n2 == 0 || n2 >= n {
			return p
		}
		return windows.UTF16ToString(buf[:n2])
	}

	if progFiles := os.Getenv("ProgramFiles"); progFiles != "" {
		shortPF := shortOf(progFiles)
		if !isSameCleanPath(progFiles, shortPF) {
			t.Fatalf("isSameCleanPath(%q, %q) = false, want true", progFiles, shortPF)
		}
	}

	sub := filepath.Join(t.TempDir(), "longsubdir_acl_83")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	shortSub := shortOf(sub)
	if !isSubdirOfTemp(sub) {
		t.Fatalf("isSubdirOfTemp(%q) = false, want true", sub)
	}
	if !isSubdirOfTemp(shortSub) {
		t.Fatalf("isSubdirOfTemp(short %q) = false, want true", shortSub)
	}
	if !isWindowsTempRootAncestor(shortOf(os.TempDir())) {
		t.Fatalf("isWindowsTempRootAncestor(short temp) = false, want true")
	}
}
