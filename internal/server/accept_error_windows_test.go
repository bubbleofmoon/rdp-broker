package server

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestTerminalAcceptErrorStopsServer(t *testing.T) {
	testTerminalAcceptError(t, windows.WSAENOTSOCK)
}
