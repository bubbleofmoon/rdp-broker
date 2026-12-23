package main

import (
	"errors"
	"os"

	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/releaseverify"
)

func installedSettings() profile.Settings { return profile.Settings{} }

func platformCommand(args []string, _ <-chan os.Signal) (int, bool, error) {
	if len(args) == 0 || args[0] != "-verify-release" {
		return 0, false, nil
	}
	if len(args) != 3 {
		return 1, true, errors.New("usage: -verify-release owner/repository vMAJOR.MINOR.PATCH")
	}
	return 0, true, releaseverify.VerifyFiles(args[1], args[2])
}
