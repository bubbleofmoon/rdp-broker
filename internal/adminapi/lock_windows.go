//go:build windows

package adminapi

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

const deleteLockBeforeUnlock = false

func openLockFile(path string) (*os.File, error) {
	// Go's os.OpenFile on Windows omits FILE_SHARE_DELETE (so concurrent
	// Release() os.Remove gets ERROR_SHARING_VIOLATION instead of marking the
	// lock file DELETE_PENDING) and automatically handles \\?\ long paths.
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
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
