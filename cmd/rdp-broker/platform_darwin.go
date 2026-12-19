package main

import (
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"os"
)

func installedSettings() profile.Settings { return profile.Settings{} }

func platformCommand([]string, <-chan os.Signal) (int, bool, error) { return 0, false, nil }
