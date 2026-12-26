package netchange

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func routeSocket() (int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	return fd, err
}

func relevant(data []byte) bool {
	// All Darwin routing messages share length, version and type in their
	// first four bytes. Skip peer/neighbor cache churn on individual hosts.
	if len(data) < 4 || data[2] != unix.RTM_VERSION {
		return false
	}
	switch data[3] {
	case unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.RTM_IFINFO, unix.RTM_IFINFO2:
		return true
	case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE:
		return len(data) >= 12 && data[8]&unix.RTF_HOST == 0
	}
	return false
}
