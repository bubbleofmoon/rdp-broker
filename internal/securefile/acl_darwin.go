package securefile

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func checkPOSIXAccessACL(fd int, path string, _ int) error {
	// The mode check separately allows the service group on root-owned
	// secrets. An additional named ACL grant is outside that policy.
	return checkDarwinACL(fd, path, 0)
}

func checkPathIntegrityACL(path string, expected os.FileInfo) error {
	// O_EVTONLY permits metadata inspection of execute-only files and
	// directories. O_NOFOLLOW keeps the check on the final object.
	fd, err := unix.Open(path, unix.O_EVTONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %q for ACL inspection: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	if expected != nil {
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if !os.SameFile(expected, info) {
			return fmt.Errorf("inspect ACL of %q: %w", path, ErrFileIdentityChanged)
		}
	}

	// Read, search, and metadata access do not confer replacement rights.
	// These bit positions are KAUTH_VNODE_* from <sys/kauth.h>.
	const readAndExecute = 1<<1 | 1<<3 | 1<<7 | 1<<9 | 1<<11 | 1<<20 | 1<<22 | 1<<24
	return checkDarwinACL(fd, path, readAndExecute)
}

func checkDarwinACL(fd int, path string, allowedRights uint32) error {
	// fgetattrlist returns the ACL attached to this descriptor. Requesting
	// the returned-attribute bitmap distinguishes absent ACLs from errors.
	attrs := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT,
		Commonattr: unix.ATTR_CMN_RETURNED_ATTRS | unix.ATTR_CMN_EXTENDED_SECURITY}
	// XNU bounds an ACL at 128 entries of 24 bytes plus a filesec header.
	var buf [4096]byte
	_, _, errno := syscall.Syscall6(unix.SYS_FGETATTRLIST, uintptr(fd), uintptr(unsafe.Pointer(&attrs)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), unix.FSOPT_REPORT_FULLSIZE, 0)
	if errno != 0 {
		return fmt.Errorf("inspect extended ACL of %q: %w", path, errno)
	}
	if !darwinACLAllowsOnly(buf[:], allowedRights) {
		return fmt.Errorf("refuse %q: %w (unsafe or invalid extended ACL)", path, ErrInsecurePermissions)
	}
	return nil
}
