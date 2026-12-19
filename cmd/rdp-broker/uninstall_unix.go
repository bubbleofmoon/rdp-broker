//go:build !windows

package main

import (
	"os"
	"os/exec"
	"strings"

	"github.com/bubbleofmoon/rdp-broker/contrib/install"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
)

func removeInstall(dir string, purge bool) error {
	store, err := profile.DefaultStore()
	if err != nil {
		return err
	}
	s, err := store.Load()
	managed := hasService() && (dir == "/usr/local/bin" || err == nil && (s.ManagedService || s.Mode == profile.Service))
	if managed {
		if err := manageService("purge", nil); err != nil {
			return err
		}
		if dir == "/usr/local/bin" {
			return removeUserFiles("--uninstall-user-data")
		}
	}
	if dir == "/usr/local/bin" && os.Geteuid() != 0 {
		cmd := exec.Command("/usr/bin/sudo", "-H", "--", "/usr/local/bin/rdp-broker", "uninstall", "--yes")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return err
		}
		return removeUserFiles("--uninstall-user-data")
	}
	args := []string{"--uninstall", "--install-dir", dir}
	if purge {
		args = append(args, "--purge")
	}
	return removeUserFiles(args...)
}

// Use the same uninstall policy as the standalone installer and keep
// per-user cleanup in the caller's original account.
func removeUserFiles(args ...string) error {
	cmd := exec.Command("/bin/sh", append([]string{"-s", "--"}, args...)...)
	cmd.Stdin = strings.NewReader(install.User)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
