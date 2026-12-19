//go:build !linux

package main

import (
	"errors"
	"os"

	"github.com/bubbleofmoon/rdp-broker/internal/profile"
)

func hasService() bool        { return false }
func legacyService() bool     { return false }
func serviceDefault() bool    { return false }
func canInstallService() bool { return false }

func installService(profile.Settings) error {
	return errors.New("the systemd server requires Linux")
}
func manageService(string, <-chan os.Signal) error {
	return errors.New("this profile requires Linux, run rdp-broker setup")
}
