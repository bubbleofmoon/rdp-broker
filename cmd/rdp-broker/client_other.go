//go:build !windows

package main

import (
	"errors"

	"github.com/bubbleofmoon/rdp-broker/internal/tui"
)

func windowsClientInstalled() bool { return false }
func removeWindowsClient() error   { return nil }
func (d *desktop) saveWindowsClient(string) error {
	return errors.New("Windows client services require Windows")
}
func (d *desktop) switchWindowsServer(string) error {
	return errors.New("Windows client services require Windows")
}
func (d *desktop) openWindowsClient(*tui.SetupSession) (int, error) {
	return 1, errors.New("Windows client services require Windows")
}

func (d *desktop) startLoginTask() (bool, error) { return false, nil }

func (d *desktop) discoverLoginTask() error { return nil }
