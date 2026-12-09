//go:build windows

package adminapi

import (
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"golang.org/x/sys/windows"
)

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

func TestAcquireRuntimeStateWindowsSurvivesTransientSharingViolation(t *testing.T) {
	t.Parallel()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid

	statePath := filepath.Join(t.TempDir(), "transient-retry", ServerStateFile)
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, []byte(`{"pid":999999,"admin_addr":"127.0.0.1:1","token":"stale"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	p, err := windows.UTF16PtrFromString(statePath)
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
		t.Fatalf("CreateFile(%q): %v", statePath, err)
	}
	go func() {
		time.Sleep(25 * time.Millisecond)
		_ = windows.CloseHandle(h)
	}()

	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		AdminAddr: "127.0.0.1:19096",
		Token:     "recovered-state-token",
	})
	if err != nil {
		_ = windows.CloseHandle(h)
		t.Fatalf("AcquireRuntimeState under transient sharing contention: %v", err)
	}
	defer func() { _ = lease.Release() }()

	got, err := ReadRuntimeState(statePath)
	if err != nil {
		t.Fatalf("ReadRuntimeState: %v", err)
	}
	if got.Token != "recovered-state-token" || got.AdminAddr != "127.0.0.1:19096" {
		t.Fatalf("ReadRuntimeState = %+v, want recovered state", got)
	}
	assertProtectedOwnerOnlyDACL(t, statePath, ownerSID)
}
