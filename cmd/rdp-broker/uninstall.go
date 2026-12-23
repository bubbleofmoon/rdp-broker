package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func executablePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

func isInstalled() bool {
	exe, err := executablePath()
	if err != nil {
		return false
	}
	data, err := securefile.ReadRegularFileNoFollow(filepath.Join(filepath.Dir(exe), ".rdp-broker.install"), 64)
	return err == nil && strings.TrimSpace(string(data)) == "rdp-broker-v1"
}

func confirmUninstall(confirmed bool) error {
	exe, err := executablePath()
	if err != nil {
		return err
	}
	if _, err := securefile.ValidateExecutablePath(exe); err != nil {
		return err
	}
	if filepath.Base(exe) != "rdp-broker" && !strings.EqualFold(filepath.Base(exe), "rdp-broker.exe") {
		return errors.New("use uninstall from the installed rdp-broker executable")
	}
	dir := filepath.Dir(exe)
	// A portable download should never remove another installation.
	marker := filepath.Join(dir, ".rdp-broker.install")
	if err := securefile.ValidateSafeTargetFile(marker); err != nil {
		return err
	}
	if !isInstalled() {
		return errors.New("no installation record next to this executable, remove portable builds manually")
	}
	if !confirmed {
		fmt.Println("This stops the installed service and removes all saved server links, settings and private keys. Links created here will stop working.")
		fmt.Print("Uninstall rdp-broker? [y/N] ")
		var answer string
		if _, err := fmt.Scanln(&answer); err != nil || !strings.EqualFold(answer, "y") {
			return nil
		}
	}
	return removeInstall(dir, true)
}
