//go:build !windows

package adminapi

import (
	"errors"
	"os"
	"syscall"
)

const deleteLockBeforeUnlock = true

func openLockFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
}

func isLockOpenContention(_ error) bool {
	return false
}

func isTransientDeletePending(_ error) bool {
	return false
}

func tryLockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func unlockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

func isLockContention(err error) bool {
	return errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN)
}

func isLockFileInUseOnRemove(err error) bool {
	return false
}

func verifyLockFileIdentity(f *os.File, lockPath string) bool {
	fiFD, err := f.Stat()
	if err != nil {
		return false
	}
	fiPath, err := os.Stat(lockPath)
	if err != nil {
		return false
	}
	return os.SameFile(fiFD, fiPath)
}
