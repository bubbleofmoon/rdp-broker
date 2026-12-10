//go:build linux

package securefile

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

func checkPOSIXAccessACL(fd int, path string, allowedGID int) error {
	const attr = "system.posix_acl_access"
	var small [256]byte
	buf := small[:]
	n, err := unix.Fgetxattr(fd, attr, buf)
	if errors.Is(err, unix.ERANGE) {
		size, sizeErr := unix.Fgetxattr(fd, attr, nil)
		if sizeErr != nil {
			err = sizeErr
		} else if size > 0 {
			buf = make([]byte, size)
			n, err = unix.Fgetxattr(fd, attr, buf)
		}
	}
	if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read POSIX access ACL of %q: %w", path, err)
	}
	if n < 4 || (n-4)%8 != 0 || binary.LittleEndian.Uint32(buf[:4]) != 2 {
		return fmt.Errorf("refuse %q: %w (invalid POSIX access ACL)", path, ErrInsecurePermissions)
	}
	groupPerm := uint16(0)
	if allowedGID >= 0 {
		groupPerm = 0o4
	}
	for entry := buf[4:n]; len(entry) > 0; entry = entry[8:] {
		tag := binary.LittleEndian.Uint16(entry[:2])
		perm := binary.LittleEndian.Uint16(entry[2:4])
		id := binary.LittleEndian.Uint32(entry[4:8])
		switch tag {
		case 0x0001, 0x0004: // ACL_USER_OBJ, ACL_GROUP_OBJ (checked via mode and mask)
			continue
		case 0x0010: // ACL_MASK
			if perm&^groupPerm == 0 {
				continue
			}
		case 0x0008: // ACL_GROUP
			if allowedGID >= 0 && uint64(id) == uint64(allowedGID) && perm&^groupPerm == 0 {
				continue
			}
		case 0x0020: // ACL_OTHER
			if perm == 0 {
				continue
			}
		}
		return fmt.Errorf("refuse %q: %w (disallowed POSIX access ACL entry)", path, ErrInsecurePermissions)
	}
	return nil
}

func repairMode000OwnerOnlyFileOS(path string, expectedInfo os.FileInfo) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("refuse to secure %q: %w (replace or remove symlink first)", path, ErrSymlink)
		}
		return fmt.Errorf("open %q: %w", path, err)
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("fstat %q: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("refuse to secure %q: not a regular file (mode %#o)", path, st.Mode)
	}
	if expSt, ok := expectedInfo.Sys().(*syscall.Stat_t); ok {
		if uint64(st.Dev) != uint64(expSt.Dev) || st.Ino != expSt.Ino {
			return fmt.Errorf("refuse to secure %q: %w (file changed concurrently)", path, ErrSymlink)
		}
	}
	uid := os.Geteuid()
	if int(st.Uid) != uid {
		return fmt.Errorf("refuse to secure %q: %w (owned by uid %d, expected current user uid %d)", path, ErrInsecurePermissions, st.Uid, uid)
	}
	if st.Mode&0o7777 != 0o600 {
		if err := chmodPinnedOwnerOnlyFile(fd, path, st); err != nil {
			return err
		}
	}
	f, info, err := openRegularNoFollow(path, syscall.O_RDONLY, "secure")
	if err != nil {
		return err
	}
	defer f.Close()
	if !os.SameFile(expectedInfo, info) {
		return fmt.Errorf("refuse to secure %q: %w", path, ErrFileIdentityChanged)
	}
	return ensureOwnerOnlyFD(f, path)
}

func chmodPinnedOwnerOnlyFile(fd int, path string, st unix.Stat_t) error {
	if cerr := unix.Fchmodat(fd, "", 0o600, unix.AT_EMPTY_PATH); cerr == nil {
		return nil
	} else if !errors.Is(cerr, syscall.ENOSYS) && !errors.Is(cerr, syscall.EOPNOTSUPP) && !errors.Is(cerr, syscall.EINVAL) {
		return fmt.Errorf("chmod %q without following symlinks: %w", path, cerr)
	}

	procPath := "/proc/self/fd/" + strconv.Itoa(fd)
	var procSt unix.Stat_t
	if err := unix.Stat(procPath, &procSt); err != nil {
		return fmt.Errorf("chmod %q without following symlinks: inspect pinned fd: %w", path, err)
	}
	if uint64(procSt.Dev) != uint64(st.Dev) || procSt.Ino != st.Ino {
		return fmt.Errorf("refuse to secure %q: %w (fd identity mismatch)", path, ErrSymlink)
	}
	if cerr := unix.Chmod(procPath, 0o600); cerr != nil {
		return fmt.Errorf("chmod %q without following symlinks: %w", path, cerr)
	}
	return nil
}
