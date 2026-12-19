// Command rdp-broker-background is the Windows Task Scheduler entry point.
// Build it as a Windows GUI executable. It has no window and starts the
// console client with CREATE_NO_WINDOW, preserving its supervisor exit code.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
	"golang.org/x/sys/windows"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "-version" {
		fmt.Println(version.Format("rdp-broker-background"))
		return
	}
	if len(os.Args) < 2 || os.Args[1] != "-daemon" {
		os.Exit(2)
	}
	exe, err := os.Executable()
	if err != nil {
		os.Exit(1)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		os.Exit(1)
	}
	target := filepath.Join(filepath.Dir(exe), "rdp-broker.exe")
	if err := securefile.ValidateSafeTargetFile(target); err != nil {
		os.Exit(1)
	}
	if _, err := securefile.ValidateExistingSafeDir(filepath.Dir(target)); err != nil {
		os.Exit(1)
	}
	cmd := exec.Command(target, os.Args[1:]...)
	cmd.Dir = filepath.Dir(target)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(entry), "RDP_BROKER_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	if err := cmd.Run(); err != nil {
		if failed, ok := err.(*exec.ExitError); ok {
			os.Exit(failed.ExitCode())
		}
		os.Exit(1)
	}
}
