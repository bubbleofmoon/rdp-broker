//go:build !windows

package clientcmd

import (
	"context"
	"errors"
	"syscall"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
)

func serviceStateForUpdate() (adminapi.RuntimeState, error) {
	return adminapi.RuntimeState{}, adminapi.ErrNoRuntimeState
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func loginUpdater(context.Context) (tui.UpdateService, error) { return nil, nil }
