package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/bubbleofmoon/rdp-broker/contrib/install"
	"golang.org/x/sys/windows"
)

// Windows cannot unlink an executing image. The bundled uninstaller does
// all synchronous work first, renames the executable, then waits for this
// process to exit before deleting only the renamed file.
func removeInstall(dir string, purge bool) error {
	if err := removeWindowsClient(); err != nil {
		return err
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	shell := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	const uninstallCommand = `$ErrorActionPreference='Stop'
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
$source=[Console]::In.ReadToEnd()
& ([scriptblock]::Create($source)) -Uninstall -SelfRemove -InstallDir $env:RDP_BROKER_INSTALL_DIR -Purge:($env:RDP_BROKER_PURGE -eq 'true')`
	cmd := exec.Command(shell, "-NoProfile", "-NonInteractive", "-Command", uninstallCommand)
	cmd.Stdin = strings.NewReader(install.User)
	cmd.Env = append(os.Environ(), "RDP_BROKER_INSTALL_DIR="+dir, "RDP_BROKER_PURGE="+strconv.FormatBool(purge))
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	defer out.Close()
	if err := cmd.Start(); err != nil {
		return err
	}
	lines := bufio.NewScanner(out)
	for lines.Scan() {
		if lines.Text() == "RDP_BROKER_REMOVAL_READY" {
			fmt.Println("rdp-broker uninstalled.")
			return cmd.Process.Release()
		}
		fmt.Println(lines.Text())
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("uninstall: %w", err)
	}
	return lines.Err()
}
