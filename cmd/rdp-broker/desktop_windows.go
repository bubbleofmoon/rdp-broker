package main

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/bubbleofmoon/rdp-broker/contrib/install"
	"github.com/bubbleofmoon/rdp-broker/internal/cli"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
	"golang.org/x/sys/windows"
)

// The desktop session, not the filename or process title, owns one
// interactive dashboard. The background client has its own lifecycle.
func claimDashboard(name string) (windows.Handle, error) {
	key, err := windows.UTF16PtrFromString(`Local\rdp-broker-dashboard-` + name)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateMutex(nil, false, key)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		return 0, nil
	}
	return h, err
}

func installedDashboard() bool {
	// PATH callers may omit the extension or supply an alias in argv[0].
	// Resolve the actual image before consulting its installation record.
	exe, err := executablePath()
	if err != nil || !strings.EqualFold(filepath.Base(exe), "rdp-broker.exe") {
		return false
	}
	_, err = localWindowsApp(exe)
	return err == nil
}

func windowsDashboard(setup bool, signals <-chan os.Signal) (int, error) {
	account, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return 1, err
	}
	guard, err := claimDashboard(account.User.Sid.String())
	if err != nil {
		return 1, err
	}
	if guard == 0 {
		fmt.Println("rdp-broker is already open in this Windows session.")
		return 0, nil
	}
	defer func() {
		if guard != 0 {
			_ = windows.CloseHandle(guard)
		}
	}()
	if setup || pairedLauncher == "" || installedDashboard() {
		return dashboard(setup, signals)
	}
	ctx, cancel := cli.SignalContext(signals)
	target, once, err := chooseWindowsInstall(ctx)
	cancel()
	if err != nil {
		return 1, err
	}
	if once {
		return dashboard(false, signals)
	}
	if target == "" {
		return 0, nil
	}
	// The installed process must acquire the same guard. If a concurrent
	// launch wins this race only that copy will open a dashboard.
	if err := windows.CloseHandle(guard); err != nil {
		return 1, err
	}
	guard = 0
	child := exec.Command(target)
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := child.Run(); err != nil {
		return 1, err
	}
	return 0, nil
}

func localWindowsApp(target string) (string, error) {
	path, err := securefile.ValidateExecutablePathNoFollow(target)
	if err != nil {
		return "", err
	}
	marker := filepath.Join(filepath.Dir(path), ".rdp-broker.install")
	if err := securefile.ValidateSafeTargetFile(marker); err != nil {
		return "", err
	}
	data, err := securefile.ReadRegularFileNoFollow(marker, 64)
	if err != nil || strings.TrimSpace(string(data)) != "rdp-broker-v1" {
		return "", errors.New("unrecognized Windows installation")
	}
	return path, nil
}

func chooseWindowsInstall(ctx context.Context) (string, bool, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", false, err
	}
	target := filepath.Join(base, "rdp-broker", "rdp-broker.exe")
	verified, err := localWindowsApp(target)
	upgrade := err == nil
	if upgrade {
		u := updater.New(updater.Options{Role: updater.RoleBroker, TargetPath: verified})
		v, err := u.InstalledVersion(ctx)
		if err != nil {
			return "", false, err
		}
		if !updater.StableUpgrade(v, version.Version) {
			return verified, false, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", false, fmt.Errorf("check the installed copy before continuing: %w", err)
	}
	choice, err := tui.AskWindowsInstall(ctx, upgrade)
	if err != nil || choice != tui.InstallAndOpen {
		return "", choice == tui.RunOnce, err
	}
	if err := installWindowsPair(ctx, base); err != nil {
		return "", false, err
	}
	verified, err = localWindowsApp(target)
	return verified, false, err
}

// Reuse the same installer as the PowerShell command. Stage only this
// executable and its build-time companion. Never use a sibling download.
func installWindowsPair(ctx context.Context, base string) error {
	launcher, err := launcherImage()
	if err != nil {
		return err
	}
	source, err := executablePath()
	if err != nil {
		return err
	}
	source, err = securefile.ValidateExecutablePathNoFollow(source)
	if err != nil {
		return err
	}
	image, err := securefile.ReadRegularFileNoFollow(source, 128<<20)
	if err != nil {
		return err
	}
	dir, err := securefile.EnsurePrivateDir(filepath.Join(base, "rdp-broker-setup-"+rand.Text()))
	if err != nil {
		return err
	}
	defer os.Remove(dir)
	app := filepath.Join(dir, "rdp-broker.exe")
	if err := securefile.WriteOwnerOnlyFile(app, image); err != nil {
		return err
	}
	defer os.Remove(app)
	background := filepath.Join(dir, "rdp-broker-background.exe")
	if err := securefile.WriteOwnerOnlyFile(background, launcher); err != nil {
		return err
	}
	defer os.Remove(background)
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	const command = `$ErrorActionPreference='Stop'
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
$source=[Console]::In.ReadToEnd()
& ([scriptblock]::Create($source)) -Binary $env:RDP_BROKER_INSTALL_IMAGE`
	shell := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(ctx, shell, "-NoProfile", "-NonInteractive", "-Command", command)
	cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = dir, strings.NewReader(install.User), os.Stdout, os.Stderr
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(entry), "RDP_BROKER_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "RDP_BROKER_INSTALL_IMAGE="+app)
	return cmd.Run()
}

func launcherImage() ([]byte, error) {
	const limit = 8 << 20
	r, err := gzip.NewReader(strings.NewReader(pairedLauncher))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(data) == 0 || len(data) > limit {
		return nil, errors.New("invalid bundled Windows launcher")
	}
	return data, nil
}
