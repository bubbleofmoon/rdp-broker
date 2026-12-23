//go:build !windows

package main

import (
	"os"
	"os/exec"
	"strings"

	"github.com/bubbleofmoon/rdp-broker/contrib/install"
)

// Use the same PATH and marker policy as the standalone installer and
// keep per-user cleanup in the caller's original account.
func removeUserFiles(args ...string) error {
	cmd := exec.Command("/bin/sh", append([]string{"-s", "--"}, args...)...)
	cmd.Stdin = strings.NewReader(install.User)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
