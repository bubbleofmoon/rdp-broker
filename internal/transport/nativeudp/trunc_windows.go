//go:build nativeudp && windows

package nativeudp

import (
	"errors"
	"syscall"
)

const wsaEMsgSize = syscall.Errno(10040)

func isDatagramTruncated(err error) bool {
	return errors.Is(err, wsaEMsgSize)
}
