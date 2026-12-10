package client

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestTerminalAcceptErrorStopsClient(t *testing.T) {
	testTerminalAcceptError(t, windows.WSAENOTSOCK)
}
