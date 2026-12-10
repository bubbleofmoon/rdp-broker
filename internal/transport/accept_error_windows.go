package transport

import (
	"errors"

	"golang.org/x/sys/windows"
)

func isPlatformTerminalAcceptError(err error) bool {
	return errors.Is(err, windows.WSAENOTSOCK) || errors.Is(err, windows.WSAEINVAL) ||
		errors.Is(err, windows.WSAEBADF) || errors.Is(err, windows.WSAEACCES) ||
		errors.Is(err, windows.WSAEOPNOTSUPP) || errors.Is(err, windows.ERROR_INVALID_HANDLE)
}
