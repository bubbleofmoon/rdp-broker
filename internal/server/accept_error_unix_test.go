//go:build !windows

package server

import (
	"syscall"
	"testing"
)

func TestTerminalAcceptErrorStopsServer(t *testing.T) {
	testTerminalAcceptError(t, syscall.ENOTSOCK)
}
