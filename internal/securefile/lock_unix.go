//go:build !windows

package securefile

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

const deleteLockBeforeUnlock = true

func openLockFile(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, ErrSymlink
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, ErrSymlink
	}
	if err := validateLockFileOwner(path, info, os.Getuid()); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func validateLockFileOwner(path string, info os.FileInfo, expectedUID int) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("inspect ownership of lock file %q: unsupported stat type %T", path, info.Sys())
	}
	if int(st.Uid) != expectedUID {
		return fmt.Errorf("lock file %q owned by uid %d (expected %d): %w", path, st.Uid, expectedUID, ErrInsecurePermissions)
	}
	return nil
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
	fiPath, err := os.Lstat(lockPath)
	if err != nil {
		return false
	}
	return os.SameFile(fiFD, fiPath)
}
