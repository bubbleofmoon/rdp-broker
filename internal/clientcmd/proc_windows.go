//go:build windows

package clientcmd

import (
	"context"
	"errors"

	"golang.org/x/sys/windows"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/winclient"
	"github.com/bubbleofmoon/rdp-broker/internal/winservice"
)

func serviceStateForUpdate() (adminapi.RuntimeState, error) {
	if !winservice.Installed() {
		return adminapi.RuntimeState{}, adminapi.ErrNoRuntimeState
	}
	return winservice.LiveState()
}

const windowsStillActive = 259 // Win32 STILL_ACTIVE (STATUS_PENDING)

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}
	defer func() {
		_ = windows.CloseHandle(h)
	}()
	var exitCode uint32
	if err := windows.GetExitCodeProcess(h, &exitCode); err != nil {
		return false
	}
	return exitCode == windowsStillActive
}

func loginUpdater(ctx context.Context) (tui.UpdateService, error) {
	u, err := winclient.ActiveUpdater(ctx)
	if u == nil {
		return nil, err
	}
	return u, nil
}
