//go:build windows

package securefile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func setInternalDirDACLExtraWithoutPropagation(t *testing.T, dir string, ownerSID *windows.SID, extras []struct {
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

	volRoot := filepath.VolumeName(t.TempDir()) + `\`
	if err := verifySafeRootAncestorACL(volRoot); err != nil {
		t.Fatalf("verifySafeRootAncestorACL(%q): %v", volRoot, err)
	}

	safeRoot := filepath.Join(t.TempDir(), "safe-root")
	if err := os.Mkdir(safeRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	setInternalDirDACLExtraWithoutPropagation(t, safeRoot, ownerSID, []struct {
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
			setInternalDirDACLExtraWithoutPropagation(t, badRoot, ownerSID, []struct {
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

func TestInspectOwnerOnlySecurityDescriptor(t *testing.T) {
	t.Parallel()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid
	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(BuiltinUsers): %v", err)
	}

	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(ownerSID)
	pinner.Pin(usersSID)

	ownerOnlyDACL, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_ALL,
		AccessMode:        windows.SET_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(ownerSID),
		},
	}}, nil)
	if err != nil {
		t.Fatalf("ACLFromEntries(ownerOnly): %v", err)
	}

	sdBadOwner, err := windows.NewSecurityDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	if err := sdBadOwner.SetOwner(usersSID, false); err != nil {
		t.Fatal(err)
	}
	if err := sdBadOwner.SetDACL(ownerOnlyDACL, true, false); err != nil {
		t.Fatal(err)
	}
	if err := sdBadOwner.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := inspectOwnerOnlySecurityDescriptor("bad-owner.pem", sdBadOwner, ownerSID); !errors.Is(err, ErrInsecurePermissions) || ok {
		t.Fatalf("inspectOwnerOnlySecurityDescriptor(untrusted owner) = (%v, %v), want (false, ErrInsecurePermissions)", ok, err)
	}

	sdUnprotected, err := windows.NewSecurityDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	if err := sdUnprotected.SetOwner(ownerSID, false); err != nil {
		t.Fatal(err)
	}
	if err := sdUnprotected.SetDACL(ownerOnlyDACL, true, false); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := inspectOwnerOnlySecurityDescriptor("unprotected.pem", sdUnprotected, ownerSID); err != nil || ok {
		t.Fatalf("inspectOwnerOnlySecurityDescriptor(unprotected) = (%v, %v), want (false, nil)", ok, err)
	}

	sdGood, err := windows.NewSecurityDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	if err := sdGood.SetOwner(ownerSID, false); err != nil {
		t.Fatal(err)
	}
	if err := sdGood.SetDACL(ownerOnlyDACL, true, false); err != nil {
		t.Fatal(err)
	}
	if err := sdGood.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		t.Fatal(err)
	}
	if ok, reason, err := inspectOwnerOnlySecurityDescriptor("good.pem", sdGood, ownerSID); err != nil || !ok {
		t.Fatalf("inspectOwnerOnlySecurityDescriptor(good) = (%v, %q, %v), want (true, \"\", nil)", ok, reason, err)
	}
}

func TestWriteOwnerOnlyFile222To247CharParentDir(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for len(dir) < 222 {
		next := filepath.Join(dir, strings.Repeat("d", 20))
		if len(next) >= 247 {
			rem := 235 - len(dir) - 1
			if rem < 1 {
				rem = 1
			}
			next = filepath.Join(dir, strings.Repeat("d", rem))
		}
		if _, err := EnsurePrivateDir(next); err != nil {
			t.Fatalf("EnsurePrivateDir(%d chars): %v", len(next), err)
		}
		dir = next
	}
	if len(dir) < 222 || len(dir) >= 248 {
		t.Fatalf("constructed dir length %d outside [222, 247]", len(dir))
	}

	target := filepath.Join(dir, "s.dat")
	want := []byte("owner-only-payload-under-long-stage-name")
	if err := WriteOwnerOnlyFile(target, want); err != nil {
		t.Fatalf("WriteOwnerOnlyFile(%d-char parent dir): %v", len(dir), err)
	}
	got, err := ReadOwnerOnlyFile(target, 1024)
	if err != nil {
		t.Fatalf("ReadOwnerOnlyFile: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("ReadOwnerOnlyFile = %q, want %q", got, want)
	}
}

func TestValidateExistingBaseComponentsDriveRootAncestor(t *testing.T) {
	t.Parallel()

	vol := filepath.VolumeName(t.TempDir())
	if vol == "" {
		t.Skip("temp dir has no volume name")
	}
	root := vol + `\`
	if err := validateExistingBaseComponents(root, false, &winTempPolicyCache{}); err != nil {
		t.Fatalf("validateExistingBaseComponents(%q, false) = %v, want nil", root, err)
	}
	if err := validateExistingBaseComponents(root, true, &winTempPolicyCache{}); err == nil {
		t.Fatalf("validateExistingBaseComponents(%q, true) succeeded, want rejection of drive root as leaf private dir", root)
	}
}

func TestVerifyLockFileOwnerSD(t *testing.T) {
	t.Parallel()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	userSID := tu.User.Sid
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(LocalSystem): %v", err)
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(BuiltinAdministrators): %v", err)
	}
	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(BuiltinUsers): %v", err)
	}
	worldSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(World): %v", err)
	}
	authUsersSID, err := windows.CreateWellKnownSid(windows.WinAuthenticatedUserSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(AuthenticatedUser): %v", err)
	}

	for _, tc := range []struct {
		name     string
		ownerSID *windows.SID
		wantOK   bool
	}{
		{name: "current_user", ownerSID: userSID, wantOK: true},
		{name: "local_system", ownerSID: systemSID, wantOK: true},
		{name: "builtin_administrators", ownerSID: adminsSID, wantOK: true},
		{name: "builtin_users", ownerSID: usersSID, wantOK: false},
		{name: "world", ownerSID: worldSID, wantOK: false},
		{name: "authenticated_users", ownerSID: authUsersSID, wantOK: false},
		{name: "missing_owner", ownerSID: nil, wantOK: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := windows.NewSecurityDescriptor()
			if err != nil {
				t.Fatalf("NewSecurityDescriptor: %v", err)
			}
			if tc.ownerSID != nil {
				if err := sd.SetOwner(tc.ownerSID, false); err != nil {
					t.Fatalf("SetOwner: %v", err)
				}
			}
			err = verifyLockFileOwnerSD("test.lock", sd, userSID)
			if tc.wantOK && err != nil {
				t.Fatalf("verifyLockFileOwnerSD(%s) = %v, want nil", tc.name, err)
			}
			if !tc.wantOK && !errors.Is(err, ErrInsecurePermissions) {
				t.Fatalf("verifyLockFileOwnerSD(%s) = %v, want ErrInsecurePermissions", tc.name, err)
			}
		})
	}

	if err := verifyLockFileOwnerSD("nil.lock", nil, userSID); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("verifyLockFileOwnerSD(nil sd) = %v, want ErrInsecurePermissions", err)
	}

	// Verify symlink lock file is rejected by AcquireFileLock on Windows when symlink creation is permitted.
	dir := t.TempDir()
	target := filepath.Join(dir, "real.lock")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "sym.lock")
	if err := os.Symlink(target, sym); err == nil {
		if _, err := AcquireFileLock(sym); !errors.Is(err, ErrSymlink) {
			t.Fatalf("AcquireFileLock(symlink) = %v, want ErrSymlink", err)
		}
	}
}
