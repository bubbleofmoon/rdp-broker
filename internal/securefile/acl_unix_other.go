//go:build !windows && !linux

package securefile

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func checkPOSIXAccessACL(int, string, int) error { return nil }

func repairMode000OwnerOnlyFileOS(path string, linfo os.FileInfo) error {
	parent, base, err := splitRawPath(path)
	if err != nil {
		return err
	}
	dir, err := ValidateExistingSafeDir(parent)
	if err != nil {
		return fmt.Errorf("refuse to secure %q in unsafe directory: %w", path, err)
	}
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open private directory %q: %w", dir, err)
	}
	defer unix.Close(dirFD)

	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("stat %q without following symlinks: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("refuse to secure %q: %w (expected a regular file)", path, ErrSymlink)
	}
	if st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("refuse to secure %q: %w (owned by uid %d)", path, ErrInsecurePermissions, st.Uid)
	}
	expected, ok := linfo.Sys().(*syscall.Stat_t)
	if !ok || uint64(st.Dev) != uint64(expected.Dev) || st.Ino != expected.Ino {
		return fmt.Errorf("refuse to secure %q: %w", path, ErrFileIdentityChanged)
	}
	return fmt.Errorf("refuse to repair unreadable mode-000 file %q without descriptor-bound chmod: %w", path, ErrInsecurePermissions)
}
