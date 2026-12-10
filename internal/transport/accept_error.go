package transport

import (
	"errors"
	"net"
	"syscall"
)

// IsTerminalAcceptError identifies listener failures that cannot recover by retrying.
func IsTerminalAcceptError(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.EBADF) ||
		errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSOCK) ||
		errors.Is(err, syscall.EOPNOTSUPP) || isPlatformTerminalAcceptError(err)
}
