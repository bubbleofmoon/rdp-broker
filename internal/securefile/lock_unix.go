//go:build !windows

package securefile

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

const deleteLockBeforeUnlock = true

func openLockFile(path string, shared bool) (*os.File, error) {
	flags := syscall.O_CREAT | syscall.O_RDWR
	if shared {
		flags = syscall.O_RDONLY
	}
	fd, err := syscall.Open(path, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENXIO) {
			return nil, ErrSymlink
		}
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		_ = syscall.Close(fd)
		return nil, ErrSymlink
	}
	if err := syscall.SetNonblock(fd, false); err != nil {
		_ = syscall.Close(fd)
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
	if err := validateLockFileOwner(path, info, os.Geteuid()); err != nil {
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
	if info.Mode()&(0o077|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Errorf("lock file %q has insecure permissions %#o: %w", path, info.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky), ErrInsecurePermissions)
	}
	return nil
}

func isLockOpenContention(_ error) bool {
	return false
}

func isTransientDeletePending(_ error) bool {
	return false
}

func tryLockFile(f *os.File, shared bool) error {
	mode := syscall.LOCK_EX
	if shared {
		mode = syscall.LOCK_SH
	}
	return syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB)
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
