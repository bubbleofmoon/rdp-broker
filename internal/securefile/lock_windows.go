//go:build windows

package securefile

import (
	"errors"
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/windows"
)

const deleteLockBeforeUnlock = false

func openLockFile(path string) (*os.File, error) {
	winPath, err := ToWinLongPath(path)
	if err != nil {
		return nil, err
	}
	p16, err := windows.UTF16PtrFromString(winPath)
	if err != nil {
		return nil, err
	}
	// Omit FILE_SHARE_DELETE so concurrent Release() os.Remove gets
	// ERROR_SHARING_VIOLATION instead of marking the lock file DELETE_PENDING,
	// and pass FILE_FLAG_OPEN_REPARSE_POINT so symlinks/junctions are rejected.
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	if _, verr := validateRegularFileHandle(h, path, "lock"); verr != nil {
		_ = windows.CloseHandle(h)
		return nil, verr
	}
	if verr := verifyLockFileOwnerHandle(h, path); verr != nil {
		_ = windows.CloseHandle(h)
		return nil, verr
	}
	return os.NewFile(uintptr(h), winPath), nil
}

func verifyLockFileOwnerHandle(h windows.Handle, path string) error {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("resolve current process token user: %w", err)
	}
	sd, err := windows.GetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("inspect security info of %q: %w", path, err)
	}
	defer runtime.KeepAlive(sd)
	return verifyLockFileOwnerSD(path, sd, tu.User.Sid)
}

func verifyLockFileOwnerSD(path string, sd *windows.SECURITY_DESCRIPTOR, userSID *windows.SID) error {
	if sd == nil || userSID == nil {
		return fmt.Errorf("lock file %q has missing security descriptor or user SID: %w", path, ErrInsecurePermissions)
	}
	ownerSID, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read owner SID of %q: %w", path, err)
	}
	if !isTrustedDirOwnerSID(ownerSID, userSID) {
		return fmt.Errorf("lock file %q has untrusted owner SID %v: %w", path, ownerSID, ErrInsecurePermissions)
	}
	return nil
}

func isLockOpenContention(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}

func isTransientDeletePending(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED)
}

func tryLockFile(f *os.File) error {
	var ol windows.Overlapped
	return windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0,
		1,
		0,
		&ol,
	)
}

func unlockFile(f *os.File) error {
	var ol windows.Overlapped
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ol)
}

func isLockContention(err error) bool {
	return errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}

func isLockFileInUseOnRemove(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}

func verifyLockFileIdentity(_ *os.File, _ string) bool {
	return true
}
