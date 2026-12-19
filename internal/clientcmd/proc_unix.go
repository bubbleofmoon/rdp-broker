//go:build !windows

package clientcmd

import (
	"errors"
	"syscall"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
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
