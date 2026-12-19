//go:build !windows

package main

import (
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/bubbleofmoon/rdp-broker/contrib/install"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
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
			if _, err := securefile.ValidateExistingSafeDir(store.Dir); err == nil {
				// Remove only the operator's broker profile, never root's
				// personal configuration on behalf of a sudo caller.
				if err := os.RemoveAll(store.Dir); err != nil {
					return err
				}
			}
			return nil
		}
	}
	if dir == "/usr/local/bin" {
		if os.Geteuid() != 0 {
			args := []string{"/usr/bin/sudo", "-H", "--", "/usr/local/bin/rdp-broker", "uninstall", "--yes"}
			return syscall.Exec(args[0], args, os.Environ())
		}
	}
	args := []string{"-s", "--", "--uninstall", "--install-dir", dir}
	if purge {
		args = append(args, "--purge")
	}
	cmd := exec.Command("/bin/sh", args...)
	cmd.Stdin = strings.NewReader(install.User)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
