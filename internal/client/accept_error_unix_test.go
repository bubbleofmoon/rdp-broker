//go:build !windows

package client

import (
	"syscall"
	"testing"
)

func TestTerminalAcceptErrorStopsClient(t *testing.T) {
	testTerminalAcceptError(t, syscall.ENOTSOCK)
}
