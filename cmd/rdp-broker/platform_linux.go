package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/bubbleofmoon/rdp-broker/contrib/install"
	"github.com/bubbleofmoon/rdp-broker/internal/cli"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/servercmd"
	"github.com/bubbleofmoon/rdp-broker/internal/systemd"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

func hasService() bool {
	data, err := securefile.ReadRegularFileNoFollow("/etc/systemd/system/"+systemd.Unit, 65536)
	return err == nil && strings.Contains(string(data), "ExecStart="+systemd.Executable+" -systemd ") && strings.Contains(string(data), "User=rdp-broker-svc\n")
}

func legacyService() bool {
	data, err := securefile.ReadRegularFileNoFollow("/etc/systemd/system/"+systemd.Unit, 65536)
	if err != nil {
		return false
	}
	unit := string(data)
	return strings.Contains(unit, "ExecStart=/usr/local/bin/rdp-broker-server ") &&
		strings.Contains(unit, "User=rdp-broker\n") && strings.Contains(unit, "-psk-file /etc/rdp-broker/psk ")
}

func installedSettings() profile.Settings {
	s := profile.Settings{Mode: profile.Service, Port: 3389}
	data, err := securefile.ReadRegularFileNoFollow("/etc/systemd/system/"+systemd.Unit, 65536)
	if err != nil {
		return s
	}
	return readUnitSettings(data)
}

func readUnitSettings(data []byte) profile.Settings {
	s := profile.Settings{Mode: profile.Service, Port: 3389, ManagedService: true}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "-bbr", "-bbr=true":
			s.BBR = true
			continue
		case "-bbr=false":
			s.BBR = false
			continue
		}
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "-stream-idle":
			_ = s.StreamIdle.Set(fields[1])
		case "-public-host":
			s.Host = fields[1]
		case "-listen":
			_, port, err := net.SplitHostPort(fields[1])
			if err == nil {
				s.Port, _ = strconv.Atoi(port)
			}
		}
	}
	return s
}

func canInstallService() bool {
	_, err := os.Stat("/run/systemd/system")
	_, unitErr := os.Lstat("/etc/systemd/system/" + systemd.Unit)
	return err == nil && errors.Is(unitErr, os.ErrNotExist)
}

func serviceDefault() bool {
	if !hasService() {
		return false
	}
	store, err := profile.DefaultStore()
	if err != nil {
		return false
	}
	s, err := store.Load()
	if err == nil {
		return s.Mode == profile.Service
	}
	exe, err := executablePath()
	return err == nil && exe == systemd.Executable
}

func platformCommand(args []string, signals <-chan os.Signal) (int, bool, error) {
	if len(args) == 1 && args[0] == "-service-dashboard" {
		delegate, err := systemd.NewDashboardUpdater()
		if err != nil {
			return 1, true, err
		}
		defer delegate.Close()
		session := &tui.SetupSession{External: true}
		code := servercmd.Run([]string{"-attach", "-state-file", systemd.StateFile}, "", delegate, signals, session)
		if session.Result.Action == tui.OpenSettings {
			code = systemd.SettingsExit
		}
		return code, true, nil
	}
	if len(args) > 0 && args[0] == "service" {
		switch strings.Join(args[1:], " ") {
		case "", "open":
			err := manageService("open", signals)
			if errors.Is(err, errSettings) {
				return systemd.SettingsExit, true, nil
			}
			return 0, true, err
		case "disable":
			return 0, true, manageService("disable", signals)
		case "update":
			return 0, true, manageService("update", signals)
		case "uninstall --yes":
			return 0, true, manageService("purge", signals)
		}
		return 1, true, errors.New("usage: rdp-broker service [open|update|disable|uninstall --yes]")
	}
	return 0, false, nil
}

func manageService(action string, signals <-chan os.Signal) error {
	if !hasService() {
		return errors.New("no installed service found, run rdp-broker setup")
	}
	if _, err := securefile.ValidateExecutablePath(systemd.Executable); err != nil {
		return errors.New("run the new Linux service installer once to migrate the old unit")
	}
	exe, err := executablePath()
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 || exe != systemd.Executable {
		// Use only the fixed system installation across the privilege boundary.
		argv := []string{systemd.Executable, "service", action}
		if action == "purge" {
			argv = []string{systemd.Executable, "service", "uninstall", "--yes"}
		}
		if os.Geteuid() != 0 {
			fmt.Fprintln(os.Stderr, "Requesting administrator access for the installed rdp-broker service.")
			argv = append([]string{"/usr/bin/sudo", "-H", "--"}, argv...)
		}
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		return serviceResult(cmd.Run())
	}
	ctx, cancel := cli.SignalContext(signals)
	defer cancel()
	switch action {
	case "open":
		return serviceResult(systemd.Dashboard(ctx))
	case "disable":
		return exec.CommandContext(ctx, systemd.Control, "disable", "--now", systemd.Unit).Run()
	case "update":
		fmt.Println("Checking for a verified update…")
		res, err := systemd.Update(ctx, "")
		if err != nil {
			return err
		}
		if res.Updated {
			fmt.Printf("Service running %s. Existing sessions can finish on the previous version.\n", res.LatestVersion)
		} else {
			fmt.Printf("Already up to date (%s).\n", res.CurrentVersion)
		}
		return nil
	case "purge":
		return runInstaller(ctx, "--uninstall", "--purge")
	}
	return errors.New("unknown service action")
}

func serviceResult(err error) error {
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == systemd.SettingsExit {
		return errSettings
	}
	return err
}

func serviceNetworkArgs(s profile.Settings) []string {
	bbr := "--no-bbr"
	if s.BBR {
		bbr = "--bbr"
	}
	args := []string{"--listen", s.Address()}
	if s.Host != "" {
		args = append(args, "--public-host", s.Host)
	}
	return append(args, bbr, "--stream-idle", s.StreamIdle.String())
}

func installService(s profile.Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if hasService() {
		return runInstaller(context.Background(), append([]string{"--reconfigure"}, serviceNetworkArgs(s)...)...)
	}
	if s.Host == "" {
		return errors.New("no existing service, enter a public host to create a link")
	}
	if !canInstallService() && !legacyService() {
		return errors.New("systemd installation is unavailable")
	}
	// Leave unrelated desktop services and configuration alone. The
	// standalone installer still supports explicit xrdp deployments.
	args := append([]string{"--no-decoy"}, serviceNetworkArgs(s)...)
	if legacyService() {
		args[0] = "--migrate"
	}
	exe, err := executablePath()
	if err != nil {
		return err
	}
	if exe == systemd.Executable {
		args = append(args, "--binary", exe)
	} else if !version.IsDev(version.Version) {
		args = append(args, "--version", version.Version)
	} else {
		return errors.New("use install-server.sh --binary with a root-owned build for local development")
	}
	return runInstaller(context.Background(), args...)
}

func runInstaller(ctx context.Context, args ...string) error {
	argv := append([]string{"/bin/sh", "-s", "--"}, args...)
	if os.Geteuid() != 0 {
		argv = append([]string{"/usr/bin/sudo", "-H", "--"}, argv...)
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = strings.NewReader(install.Server)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.Dir = filepath.Dir(systemd.Executable)
	for _, item := range os.Environ() {
		if !strings.HasPrefix(item, "RDP_BROKER_") {
			cmd.Env = append(cmd.Env, item)
		}
	}
	return cmd.Run()
}
